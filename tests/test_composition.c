/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_composition.c - A04 self-test for holo/composition.h.
 *
 * Self-contained: builds its own temporary A02 registry (G01-shaped synthetic
 * bytes: pages.tsv, local note, 4x4 page stand-ins, an offline external repo)
 * and its own composition stores under %TEMP%/holo-composition-<pid>.  Writes
 * nothing outside that temporary directory and never touches data/ or the
 * repository root.
 *
 * Covers the A04 card acceptance items:
 *   - ordered composition of pages from two repos + a local note; reorder keeps
 *     source digests/objects untouched;
 *   - recursive deep chain (doc -> page -> region image -> page image / text)
 *     resumed page by page with cursors, no omission (with unaltered cursors);
 *   - cycles (self, mutual, back-edge through a ref child) terminate with
 *     REFERENCE_CYCLE; repeated references are kept and not mistaken for cycles;
 *   - external repo offline: local items and local note readable, external item
 *     reported unavailable (partial); online: ok + degraded missing optional;
 *   - budgets (0 / tiny / huge), max_depth/max_nodes hard caps, page_nodes and
 *     page_bytes continuation, cursor validation against store generation;
 *   - corrupt / forbidden definitions rejected (format, JSON, fields, order,
 *     undeclared deps, auto-trigger, orchestration, provenance follow);
 *   - failed puts leave the previous manifest byte-identical; atomic write
 *     failure keeps the old state; reopen sees committed state;
 *   - provenance trace marks cycles without blocking (P27), records unknown
 *     targets, includes A02 promoted_from edges.
 */
#include <stdarg.h>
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

#include "holo/composition.h"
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

static void check_eq_ll(const char *name, long long got, long long want) {
    if (got != want) {
        printf("DETAIL %s: got %lld want %lld\n", name, got, want);
    }
    check(name, got == want);
}

static void check_str(const char *name, const char *got, const char *want) {
    if (got == NULL || want == NULL || strcmp(got, want) != 0) {
        printf("DETAIL %s: got '%s' want '%s'\n", name,
               got ? got : "(null)", want ? want : "(null)");
    }
    check(name, got != NULL && want != NULL && strcmp(got, want) == 0);
}

static int str_eq(const char *a, const char *b) {
    return a != NULL && b != NULL && strcmp(a, b) == 0;
}

/* ------------------------------------------------------------------------- */
/* G01 public golden constants (A01 fixture / G01 expected.json)              */
/* ------------------------------------------------------------------------- */
#define SHA_PAGES3 \
    "a230edf284886a57558059e0c953ea59e83bff8d3033bf33aa0823b8d45f3a61"
#define SHA_TEXT \
    "4e15edc147d8e5c3111228b6552b0906cf2ccdd8f1f41fef25a9685529820334"
#define SHA_P04R01 \
    "101b20ee17031449a678328642c82052af3e64d2a70b3194e1ead44c336f0d9d"
#define SHA_P07R02 \
    "e25575b26de9320e987551005ff3213890128d0e438d09d000cb63f8e467143a"
/* G01 p07r01 selector [561,567) ("疆域", 6 bytes). */
#define SHA_JIANGYU \
    "7bdfde86f6411b561e6f7b0e2215d570436aa6ce36ae7df74e8167616487cc4c"
#define SHA_NOTE \
    "975cb8df8982e8ad3d4409d6275bd004a08e6295e387b811d471a23d827d9cc2"
/* "海防图说 卷一" (19 bytes, synthetic external text). */
#define SHA_EXT \
    "c8eca8bb2a226b8bd3d2af9376c8cc9886ed3efb32b0075bdc1f3e9ba5408b2a"
/* Synthetic 4x4 RGB888 page stand-in and its [0,0,2,2] crop (A02 test). */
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

static const char ext_text[] = "海防图说 卷一";
static const char p03r02_text[] = "本卷所载地方治理与疆域沿革";
static const char p04r01_text[] = "民风土俗，岁时节令。";
static const char p07r02_text[] = "山川险要，具见图说。";

static unsigned char page_img[48];
static unsigned char page_crop[12];

/* ------------------------------------------------------------------------- */
/* Filesystem / string helpers                                                */
/* ------------------------------------------------------------------------- */
static char g_root[512];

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
    snprintf(out, out_len, "%s/holo-composition-%d", base, (int)get_pid());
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
    data[got] = '\0';
    *out = data;
    *out_len = got;
    return 0;
}

static int write_whole(const char *path, const char *data, size_t len) {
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

static int file_sha(const char *path, char out[65]) {
    char *data = NULL;
    size_t len = 0;
    if (read_whole(path, &data, &len) != 0) {
        return -1;
    }
    holo_sha256_hex(data, len, out);
    free(data);
    return 0;
}

static int path_exists(const char *path) { return holo_path_state(path) == 1; }

static void mkdir_or_die(const char *path) {
    if (!path_exists(path) && make_dir(path) != 0) {
        printf("FAIL cannot create %s\n", path);
        failures++;
    }
}

static int json_escape_into(char *out, size_t cap, const char *s) {
    size_t o = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p != '\0') {
        unsigned char c = *p++;
        if (c == '"' || c == '\\') {
            if (o + 2 >= cap) {
                return -1;
            }
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c < 0x20) {
            int n = snprintf(out + o, cap - o, "\\u%04x", (unsigned)c);
            if (n < 0 || (size_t)n >= cap - o) {
                return -1;
            }
            o += (size_t)n;
        } else {
            if (o + 1 >= cap) {
                return -1;
            }
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    return 0;
}

/* Tiny growable text builder for JSON fixtures. */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} TBuf;

static void tb_init(TBuf *b) {
    memset(b, 0, sizeof(*b));
}

static void tb_free(TBuf *b) {
    free(b->data);
    memset(b, 0, sizeof(*b));
}

static void tb_addf(TBuf *b, const char *fmt, ...) {
    char tmp[4096];
    va_list ap;
    int n;
    if (b->oom) {
        return;
    }
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        b->oom = 1;
        return;
    }
    if (b->len + (size_t)n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 1024;
        char *next;
        while (cap < b->len + (size_t)n + 1) {
            cap *= 2;
        }
        next = (char *)realloc(b->data, cap);
        if (next == NULL) {
            b->oom = 1;
            return;
        }
        b->data = next;
        b->cap = cap;
    }
    memcpy(b->data + b->len, tmp, (size_t)n);
    b->len += (size_t)n;
    b->data[b->len] = '\0';
}

static void tb_ref(TBuf *b, const char *repo, const char *object,
                   const char *snapshot, const char *role) {
    tb_addf(b,
            "{\"format\":\"holo.object-ref.v1\",\"repo\":\"%s\","
            "\"object\":\"%s\",\"version\":{\"kind\":\"snapshot\",\"id\":"
            "\"%s\"},\"facet\":{\"role\":\"%s\"}}",
            repo, object, snapshot, role);
}

/* Appends one item: {"order":N,"note":"...",[reads],[optional_reads],
 * [pinned_sha256],"ref":{...}}.  `reads`/`optional_reads` are JSON array
 * bodies without brackets (or NULL). */
static void tb_item(TBuf *b, int order, const char *note, const char *repo,
                    const char *object, const char *snapshot, const char *role,
                    const char *reads, const char *optional_reads,
                    const char *pinned) {
    char esc[2048];
    if (json_escape_into(esc, sizeof(esc), note ? note : "") != 0) {
        b->oom = 1;
        return;
    }
    tb_addf(b, "{\"order\":%d,\"note\":\"%s\"", order, esc);
    if (reads != NULL && reads[0] != '\0') {
        tb_addf(b, ",\"reads\":[%s]", reads);
    }
    if (optional_reads != NULL && optional_reads[0] != '\0') {
        tb_addf(b, ",\"optional_reads\":[%s]", optional_reads);
    }
    if (pinned != NULL && pinned[0] != '\0') {
        tb_addf(b, ",\"pinned_sha256\":\"%s\"", pinned);
    }
    tb_addf(b, ",\"ref\":");
    tb_ref(b, repo, object, snapshot, role);
    tb_addf(b, "}");
}

static void tb_comp_ref_item(TBuf *b, int order, const char *note,
                             const char *comp) {
    char esc[2048];
    if (json_escape_into(esc, sizeof(esc), note ? note : "") != 0) {
        b->oom = 1;
        return;
    }
    tb_addf(b, "{\"order\":%d,\"note\":\"%s\",\"composition\":\"%s\"}", order,
            esc, comp);
}

static HoloCompError put_comp(HoloCompositionStore *store, TBuf *b,
                              const char *id, const char *repo,
                              const char *snapshot, const char *title) {
    char esc[2048];
    char prefix[1024];
    char *body;
    size_t plen;
    HoloCompError e;
    char err[256];
    if (b->oom) {
        return HOLO_COMP_ERR_OUT_OF_MEMORY;
    }
    if (json_escape_into(esc, sizeof(esc), title ? title : "") != 0) {
        return HOLO_COMP_ERR_OUT_OF_MEMORY;
    }
    plen = (size_t)snprintf(prefix, sizeof(prefix),
                            "{\"id\":\"%s\",\"repo\":\"%s\",\"snapshot\":\"%s\","
                            "\"title\":\"%s\",\"items\":",
                            id, repo, snapshot, esc);
    if (plen >= sizeof(prefix)) {
        return HOLO_COMP_ERR_OUT_OF_MEMORY;
    }
    body = (char *)malloc(plen + b->len + 2);
    if (body == NULL) {
        return HOLO_COMP_ERR_OUT_OF_MEMORY;
    }
    /* b->data starts with "[" and ends with "]": splice into an object. */
    memcpy(body, prefix, plen);
    memcpy(body + plen, b->data, b->len);
    body[plen + b->len] = '}';
    body[plen + b->len + 1] = '\0';
    err[0] = '\0';
    e = holo_comp_put_composition(store, body, err, sizeof(err));
    if (e != HOLO_COMP_OK) {
        printf("DETAIL put_comp(%s) failed: %s [%s]\n", id,
               holo_comp_error_name(e), err);
    }
    free(body);
    return e;
}

/* Builds `[item,item,...]` in a TBuf. */
#define ITEMS_BEGIN(b) tb_addf((b), "[")
#define ITEMS_END(b) tb_addf((b), "]")

static int put_dep(HoloCompositionStore *store, const char *dep_id,
                   const char *kind, const char *repo, const char *unit,
                   const char *generation, const char *source,
                   const char *repo_anchor, const char *obj_anchor,
                   const char *snap_anchor, const char *role_anchor,
                   const char *content_pin) {
    TBuf b;
    char err[256];
    HoloCompError e;
    tb_init(&b);
    tb_addf(&b,
            "{\"dep_id\":\"%s\",\"kind\":\"%s\",\"repo\":\"%s\"",
            dep_id, kind, repo);
    if (unit != NULL && unit[0] != '\0') {
        tb_addf(&b, ",\"unit\":\"%s\"", unit);
    }
    if (generation != NULL && generation[0] != '\0') {
        tb_addf(&b, ",\"generation\":\"%s\"", generation);
    }
    if (source != NULL && source[0] != '\0') {
        tb_addf(&b, ",\"source\":\"%s\"", source);
    }
    tb_addf(&b, ",\"anchor_ref\":");
    tb_ref(&b, repo_anchor, obj_anchor, snap_anchor, role_anchor);
    if (content_pin != NULL && content_pin[0] != '\0') {
        tb_addf(&b, ",\"content_sha256\":\"%s\"", content_pin);
    }
    tb_addf(&b, "}");
    err[0] = '\0';
    e = (b.oom || b.data == NULL)
            ? HOLO_COMP_ERR_OUT_OF_MEMORY
            : holo_comp_put_dependency(store, b.data, err, sizeof(err));
    if (e != HOLO_COMP_OK) {
        printf("DETAIL put_dep(%s) failed: %s [%s]\n", dep_id,
               holo_comp_error_name(e), err);
    }
    tb_free(&b);
    return e == HOLO_COMP_OK ? 0 : -1;
}

static int put_see_also(HoloCompositionStore *store, const char *edge_id,
                        const char *from_repo, const char *from_object,
                        const char *to_repo, const char *to_object,
                        const char *to_snapshot) {
    TBuf b;
    char err[256];
    HoloCompError e;
    tb_init(&b);
    tb_addf(&b,
            "{\"id\":\"%s\",\"kind\":\"see_also\",\"from\":{\"repo\":\"%s\","
            "\"object\":\"%s\"},\"to\":",
            edge_id, from_repo, from_object);
    tb_ref(&b, to_repo, to_object, to_snapshot, "ocr-text");
    tb_addf(&b, "}");
    err[0] = '\0';
    e = (b.oom || b.data == NULL)
            ? HOLO_COMP_ERR_OUT_OF_MEMORY
            : holo_comp_put_provenance_edge(store, b.data, err, sizeof(err));
    if (e != HOLO_COMP_OK) {
        printf("DETAIL put_edge(%s) failed: %s [%s]\n", edge_id,
               holo_comp_error_name(e), err);
    }
    tb_free(&b);
    return e == HOLO_COMP_OK ? 0 : -1;
}

/* ------------------------------------------------------------------------- */
/* A02 registry fixture (G01-shaped, synthetic)                              */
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
                                const char *fallback) {
    HoloObjRefRepoSpec s;
    memset(&s, 0, sizeof(s));
    s.repo = repo;
    s.kind = kind;
    s.status = status;
    s.mounted = mounted;
    s.current = current;
    s.fallback = fallback;
    return holo_objref_add_repo(reg, &s, NULL, 0);
}

static HoloObjRefError add_snap(HoloObjRefRegistry *reg, const char *repo,
                                const char *id, const char *retention,
                                const char *unit, const char *generation,
                                const char *pin_source, const char *pin_sha) {
    HoloObjRefSnapshotSpec s;
    HoloObjRefUnitSpec u;
    HoloObjRefSourcePin p;
    memset(&s, 0, sizeof(s));
    memset(&u, 0, sizeof(u));
    memset(&p, 0, sizeof(p));
    s.repo = repo;
    s.id = id;
    s.status = "committed";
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
    return holo_objref_add_snapshot(reg, &s, NULL, 0);
}

static HoloObjRefError reg_obj(HoloObjRefRegistry *reg, const char *repo,
                               const char *object, const char *kind,
                               const char *unit, const char *generation,
                               const char *default_facet,
                               HoloObjRefFacetSpec *facets, size_t facet_count,
                               const char *const *introduced,
                               size_t introduced_count) {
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
    return holo_objref_register_object(reg, &s, NULL, 0);
}

/* Opens a registry at `dir` and registers the G01-shaped fixture.  ext_mode:
 * 0 = external/offline, 1 = mounted (online), 2 = external/unmounted. */
static HoloObjRefRegistry *setup_registry(const char *dir, int ext_mode) {
    HoloObjRefRegistry *reg = NULL;
    HoloObjRefFacetSpec facets[2];
    HoloObjRefError e;
    const char *intro1[1] = {"snap-0003"};

    if (holo_objref_open(dir, 1, &reg, NULL, 0) != HOLO_OBJREF_OK) {
        printf("FAIL cannot open registry %s\n", dir);
        failures++;
        return NULL;
    }
    e = add_repo(reg, "repo-src", "local", "mounted", "snap-0003", "snap-0004",
                 "snap-0003");
    check("registry: repo-src", e == HOLO_OBJREF_OK);
    e = add_repo(reg, "repo-album", "local", "mounted", "snap-0001",
                 "snap-0001", NULL);
    check("registry: repo-album", e == HOLO_OBJREF_OK);
    e = add_repo(reg, "repo-other", "local", "mounted", "snap-0001",
                 "snap-0001", NULL);
    check("registry: repo-other", e == HOLO_OBJREF_OK);
    e = add_repo(reg, "repo-ext", "external",
                 ext_mode == 1 ? "mounted"
                               : (ext_mode == 0 ? "offline" : "unmounted"),
                 ext_mode == 1 ? "snap-0001" : NULL, "snap-0002",
                 "snap-0001");
    check("registry: repo-ext", e == HOLO_OBJREF_OK);
    e = add_repo(reg, "repo-off", "local", "unmounted", NULL, NULL, NULL);
    check("registry: repo-off", e == HOLO_OBJREF_OK);

    e = add_snap(reg, "repo-src", "snap-0001", "text-only", "unit-docs",
                 "gen-0003", "pages", SHA_PAGES3);
    check("registry: repo-src/snap-0001", e == HOLO_OBJREF_OK);
    e = add_snap(reg, "repo-src", "snap-0002", "page-preserving", "unit-docs",
                 "gen-0002", "pages", SHA_PAGES3);
    check("registry: repo-src/snap-0002", e == HOLO_OBJREF_OK);
    e = add_snap(reg, "repo-src", "snap-0003", "page-preserving", "unit-docs",
                 "gen-0003", "pages", SHA_PAGES3);
    check("registry: repo-src/snap-0003", e == HOLO_OBJREF_OK);
    e = add_snap(reg, "repo-src", "snap-0004", "page-preserving", "unit-docs",
                 "gen-0003", "pages", SHA_PAGES3);
    check("registry: repo-src/snap-0004", e == HOLO_OBJREF_OK);
    e = add_snap(reg, "repo-album", "snap-0001", "notes-and-compositions",
                 NULL, NULL, NULL, NULL);
    check("registry: repo-album/snap-0001", e == HOLO_OBJREF_OK);
    e = add_snap(reg, "repo-other", "snap-0001", "page-preserving",
                 "unit-mirror", "gen-0001", "pages", SHA_PAGES3);
    check("registry: repo-other/snap-0001", e == HOLO_OBJREF_OK);
    e = add_snap(reg, "repo-ext", "snap-0001", "page-preserving", "unit-ext",
                 "gen-0001", NULL, NULL);
    check("registry: repo-ext/snap-0001", e == HOLO_OBJREF_OK);
    e = add_snap(reg, "repo-ext", "snap-0002", "page-preserving", "unit-ext",
                 "gen-0002", NULL, NULL);
    check("registry: repo-ext/snap-0002", e == HOLO_OBJREF_OK);

    /* p07r01 gen-0003: ocr-text (pages space) + region-image crop. */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 534, 39, "pages",
               (const unsigned char *)pages3_text, 771, 1, 520, 575, 7,
               "docB", "p07r01", 1, 520);
    facet_image(&facets[1], "region-image", page_crop, sizeof(page_crop), 2, 2,
                "block", 7, "docB", "p07r01");
    e = reg_obj(reg, "repo-src", "p07r01", "region", "unit-docs", "gen-0003",
                "ocr-text", facets, 2, NULL, 0);
    check("registry: p07r01@gen-0003", e == HOLO_OBJREF_OK);

    /* p03r02: same text as p07r01 at a different position. */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 254, 39, "pages", NULL, 0,
               1, 240, 295, 3, "docA", "p03r02", 1, 240);
    facet_image(&facets[1], "region-image", page_crop, sizeof(page_crop), 2, 2,
                "block", 3, "docA", "p03r02");
    e = reg_obj(reg, "repo-src", "p03r02", "region", "unit-docs", "gen-0003",
                "ocr-text", facets, 2, NULL, 0);
    check("registry: p03r02", e == HOLO_OBJREF_OK);

    /* p04r01: text readable, region image missing on snap-0003. */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 309, 30, "pages", NULL, 0,
               1, 295, 341, 4, "docA", "p04r01", 1, 295);
    facet_image(&facets[1], "region-image", NULL, 0, 0, 0, "block", 4, "docA",
                "p04r01");
    e = reg_obj(reg, "repo-src", "p04r01", "region", "unit-docs", "gen-0003",
                "ocr-text", facets, 2, NULL, 0);
    check("registry: p04r01 (missing region image)", e == HOLO_OBJREF_OK);

    /* p07r02: text only. */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 589, 30, "pages", NULL, 0,
               1, 575, 618, 7, "docB", "p07r02", 1, 575);
    e = reg_obj(reg, "repo-src", "p07r02", "region", "unit-docs", "gen-0003",
                "ocr-text", facets, 1, NULL, 0);
    check("registry: p07r02", e == HOLO_OBJREF_OK);

    /* pages-unit-docs: text-file; whole pages logical space. */
    facet_text(&facets[0], "text-file", NULL, 0, "pages", NULL, 0, 0, 0, 0, 0,
               NULL, NULL, 0, 0);
    e = reg_obj(reg, "repo-src", "pages-unit-docs", "text-file", "unit-docs",
                "gen-0003", "text-file", facets, 1, NULL, 0);
    check("registry: pages-unit-docs", e == HOLO_OBJREF_OK);

    /* page-0003 / page-0007: synthetic 4x4 page images. */
    facet_image(&facets[0], "page-image", page_img, sizeof(page_img), 4, 4,
                "block", 3, NULL, NULL);
    e = reg_obj(reg, "repo-src", "page-0003", "page-image", "unit-docs",
                "gen-0003", "page-image", facets, 1, NULL, 0);
    check("registry: page-0003", e == HOLO_OBJREF_OK);
    facet_image(&facets[0], "page-image", page_img, sizeof(page_img), 4, 4,
                "block", 7, NULL, NULL);
    e = reg_obj(reg, "repo-src", "page-0007", "page-image", "unit-docs",
                "gen-0003", "page-image", facets, 1, NULL, 0);
    check("registry: page-0007", e == HOLO_OBJREF_OK);
    /* page-0004: declared missing page image. */
    facet_image(&facets[0], "page-image", NULL, 0, 0, 0, "block", 4, NULL,
                NULL);
    e = reg_obj(reg, "repo-src", "page-0004", "page-image", "unit-docs",
                "gen-0003", "page-image", facets, 1, NULL, 0);
    check("registry: page-0004 (missing)", e == HOLO_OBJREF_OK);

    /* repo-other mirror: byte-identical content, different identity. */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 534, 39, "pages",
               (const unsigned char *)pages3_text, 771, 1, 520, 575, 7,
               "docB", "p07r01", 1, 520);
    e = reg_obj(reg, "repo-other", "mirror-0001", "region", "unit-mirror",
                "gen-0001", "ocr-text", facets, 1, NULL, 0);
    check("registry: repo-other/mirror-0001", e == HOLO_OBJREF_OK);

    /* repo-album local note (unitless object, self space). */
    facet_text(&facets[0], "note", (const unsigned char *)note_text,
               strlen(note_text), NULL, NULL, 0, 0, 0, 0, 0, NULL, NULL, 0, 0);
    e = reg_obj(reg, "repo-album", "note-01", "note", NULL, NULL, "note",
                facets, 1, NULL, 0);
    check("registry: repo-album/note-01", e == HOLO_OBJREF_OK);

    /* repo-ext e01r01: external source text (own logical space). */
    facet_text(&facets[0], "ocr-text", (const unsigned char *)ext_text,
               strlen(ext_text), NULL, NULL, 0, 1, 0,
               (long long)strlen(ext_text), 1, "docX", "e01r01", 0, 0);
    e = reg_obj(reg, "repo-ext", "e01r01", "region", "unit-ext", "gen-0001",
                "ocr-text", facets, 1, NULL, 0);
    check("registry: repo-ext/e01r01", e == HOLO_OBJREF_OK);

    /* Promotions (A02 promoted_from): node-p07r01 and node-p07r02. */
    {
        HoloObjRefPromoteSpec ps;
        memset(&ps, 0, sizeof(ps));
        ps.repo = "repo-src";
        ps.source_object = "p07r01";
        ps.source_facet = "ocr-text";
        ps.from_snapshot = "snap-0003";
        ps.new_object = "node-p07r01";
        ps.kind = "ocr-node";
        ps.introduced = intro1;
        ps.introduced_count = 1;
        ps.operation_ref = "promo-0001";
        ps.recorded_at = "2026-12-17T00:00:00Z";
        ps.recorded_by = "a04-test";
        e = holo_objref_promote(reg, &ps, NULL, 0);
        check("registry: promote node-p07r01", e == HOLO_OBJREF_OK);
        memset(&ps, 0, sizeof(ps));
        ps.repo = "repo-src";
        ps.source_object = "p07r02";
        ps.source_facet = "ocr-text";
        ps.from_snapshot = "snap-0003";
        ps.new_object = "node-p07r02";
        ps.kind = "ocr-node";
        ps.introduced = intro1;
        ps.introduced_count = 1;
        e = holo_objref_promote(reg, &ps, NULL, 0);
        check("registry: promote node-p07r02", e == HOLO_OBJREF_OK);
    }
    return reg;
}

/* ------------------------------------------------------------------------- */
/* Composition store fixture                                                  */
/* ------------------------------------------------------------------------- */
static int build_store(const char *dir, int missing_dep,
                       HoloCompositionStore **out) {
    HoloCompositionStore *store = NULL;
    TBuf b;
    int ok = 1;
    int i;
    const char *src_anchor_repo = "repo-src";
    const char *src_pages_obj = "pages-unit-docs";
    const char *src_pages_role = "text-file";
    char err[256];

    if (holo_comp_open(dir, 1, &store, err, sizeof(err)) != HOLO_COMP_OK) {
        printf("FAIL cannot create store %s: %s\n", dir, err);
        failures++;
        return -1;
    }

    if (!missing_dep) {
        ok &= put_dep(store, "dep-src-pages", "local-text", "repo-src",
                      "unit-docs", "gen-0003", "pages", src_anchor_repo,
                      src_pages_obj, "snap-0003", src_pages_role,
                      SHA_PAGES3) == 0;
    } else {
        ok &= put_dep(store, "dep-gone-pages", "local-text", "repo-src",
                      "unit-docs", "gen-0003", "pages", "repo-src",
                      "ghost-pages", "snap-0003", "text-file", "") == 0;
    }
    ok &= put_dep(store, "dep-src-image-p4", "local-image", "repo-src",
                  "unit-docs", "gen-0003", "image:4", "repo-src", "page-0004",
                  "snap-0003", "page-image", "") == 0;
    ok &= put_dep(store, "dep-ext-pages", "external", "repo-ext", "unit-ext",
                  "gen-0001", "pages", "repo-ext", "e01r01", "snap-0001",
                  "ocr-text", SHA_EXT) == 0;
    ok &= put_dep(store, "dep-local-note", "local-note", "repo-album", "", "",
                  "repo-album/notes/note-01.md", "repo-album", "note-01",
                  "snap-0001", "note", SHA_NOTE) == 0;
    if (!missing_dep) {
        ok &= put_dep(store, "dep-bad-pin", "local-note", "repo-album", "", "",
                      "repo-album/notes/note-01.md", "repo-album", "note-01",
                      "snap-0001", "note",
                      "0000000000000000000000000000000000000000000000000000"
                      "000000000000") == 0;
    }

    {
        const char *rp =
            missing_dep ? "\"dep-gone-pages\"" : "\"dep-src-pages\"";
        /* album-01 (G01 order and notes) */
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "重复区·页 3 版式（首次引用）", "repo-src", "p03r02",
                "snap-0003", "ocr-text", rp, "", SHA_TEXT);
        tb_addf(&b, ",");
        tb_item(&b, 2, "重复区·页 7 版式（搜索命中 520/561）", "repo-src",
                "p07r01", "snap-0003", "ocr-text", rp, "", SHA_TEXT);
        tb_addf(&b, ",");
        tb_item(&b, 3, "缺图页文字（仅文本可读）", "repo-src", "p04r01",
                "snap-0003", "ocr-text", rp, "\"dep-src-image-p4\"",
                SHA_P04R01);
        tb_addf(&b, ",");
        tb_item(&b, 4, "外仓插图（离线时明确不可用）", "repo-ext", "e01r01",
                "snap-0001", "ocr-text", "\"dep-ext-pages\"", "", SHA_EXT);
        tb_addf(&b, ",");
        tb_item(&b, 5, "页 7 邻接说明块", "repo-src", "p07r02", "snap-0003",
                "ocr-text", rp, "", SHA_P07R02);
        tb_addf(&b, ",");
        tb_item(&b, 6, "重复区·页 3 版式（再次引用，不同标注）", "repo-src",
                "p03r02", "snap-0003", "ocr-text", rp, "", SHA_TEXT);
        tb_addf(&b, ",");
        tb_item(&b, 7, "本仓自写说明（本地可读）", "repo-album", "note-01",
                "snap-0001", "note", "\"dep-local-note\"", "", SHA_NOTE);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "album-01", "repo-album", "snap-0001",
                       "疆域沿革合成图册（引用版）") == HOLO_COMP_OK;
        tb_free(&b);
    }
    {
        /* album-02: same multiset, reordered, different notes. */
        const char *rp =
            missing_dep ? "\"dep-gone-pages\"" : "\"dep-src-pages\"";
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "重排：本仓说明前置", "repo-album", "note-01",
                "snap-0001", "note", "\"dep-local-note\"", "", SHA_NOTE);
        tb_addf(&b, ",");
        tb_item(&b, 2, "重排：页 7 版式前置", "repo-src", "p07r01",
                "snap-0003", "ocr-text", rp, "", SHA_TEXT);
        tb_addf(&b, ",");
        tb_item(&b, 3, "重排：页 7 邻接说明块", "repo-src", "p07r02",
                "snap-0003", "ocr-text", rp, "", SHA_P07R02);
        tb_addf(&b, ",");
        tb_item(&b, 4, "重排：页 3 版式（首次引用）", "repo-src", "p03r02",
                "snap-0003", "ocr-text", rp, "", SHA_TEXT);
        tb_addf(&b, ",");
        tb_item(&b, 5, "重排：外仓插图引用", "repo-ext", "e01r01",
                "snap-0001", "ocr-text", "\"dep-ext-pages\"", "", SHA_EXT);
        tb_addf(&b, ",");
        tb_item(&b, 6, "重排：缺图页文字", "repo-src", "p04r01", "snap-0003",
                "ocr-text", rp, "\"dep-src-image-p4\"", SHA_P04R01);
        tb_addf(&b, ",");
        tb_item(&b, 7, "重排：页 3 版式（再次引用，不同标注）", "repo-src",
                "p03r02", "snap-0003", "ocr-text", rp, "", SHA_TEXT);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "album-02", "repo-album", "snap-0001",
                       "疆域沿革合成图册（重排版）") == HOLO_COMP_OK;
        tb_free(&b);
    }
    if (!missing_dep) {
        /* Mixed-repo ordered composition: repo-other + repo-src + repo-album.
         * mirror-0001 and p07r01 carry byte-identical text (same digest) but
         * are different objects in different repos; neither is a duplicate
         * reference or a cycle. */
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "repo-other 镜像（同内容异对象）", "repo-other",
                "mirror-0001", "snap-0001", "ocr-text", "", "", SHA_TEXT);
        tb_addf(&b, ",");
        tb_item(&b, 2, "repo-src 原件", "repo-src", "p07r01", "snap-0003",
                "ocr-text", "\"dep-src-pages\"", "", SHA_TEXT);
        tb_addf(&b, ",");
        tb_item(&b, 3, "本地说明", "repo-album", "note-01", "snap-0001",
                "note", "\"dep-local-note\"", "", SHA_NOTE);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "cross-repo", "repo-album", "snap-0001",
                       "跨仓混合编排") == HOLO_COMP_OK;
        tb_free(&b);

        /* Fixed source pinned by generation (mounted snapshot) instead of a
         * snapshot id: unit-docs@gen-0003. */
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_addf(&b,
                "{\"order\":1,\"note\":\"generation pin\",\"pinned_sha256\":"
                "\"%s\",\"reads\":[\"dep-src-pages\"],\"ref\":"
                "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
                "\"unit\":\"unit-docs\",\"generation\":\"gen-0003\"},"
                "\"facet\":{\"role\":\"ocr-text\"}}}",
                SHA_TEXT);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "gen-item", "repo-album", "snap-0001",
                       "世代钉来源") == HOLO_COMP_OK;
        tb_free(&b);

        /* Deep chain: doc-A -> pg-3/pg-7 -> region image -> page image, text.
         * pg-3 item 1 (p03r02 region-image) is the only occurrence of that
         * node and carries one inline child (page-0003 page image); pg-3
         * item 2 repeats page-0003 as a leaf, so the traversal must keep both
         * references and mark the second a duplicate reach. */
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "docA 第3页", "pg-3");
        tb_addf(&b, ",");
        tb_comp_ref_item(&b, 2, "docB 第3页", "pg-7");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "doc-A", "repo-album", "snap-0001",
                       "文献 A 递归拆分") == HOLO_COMP_OK;
        tb_free(&b);

        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_addf(&b,
                "{\"order\":1,\"note\":\"区域图（含子项：页图）\","
                "\"pinned_sha256\":\"%s\",\"ref\":",
                SHA_CROP);
        tb_ref(&b, "repo-src", "p03r02", "snap-0003", "region-image");
        tb_addf(&b,
                ",\"children\":[{\"order\":1,\"note\":\"页图（子项）\","
                "\"pinned_sha256\":\"%s\",\"ref\":",
                SHA_IMG);
        tb_ref(&b, "repo-src", "page-0003", "snap-0003", "page-image");
        tb_addf(&b, "}]},");
        tb_item(&b, 2, "页图（再次引用）", "repo-src", "page-0003",
                "snap-0003", "page-image", "", "", SHA_IMG);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "pg-3", "repo-album", "snap-0001",
                       "docA 第3页") == HOLO_COMP_OK;
        tb_free(&b);

        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "页7 区域文字（G01 520/561）", "repo-src", "p07r01",
                "snap-0003", "ocr-text", "\"dep-src-pages\"", "", SHA_TEXT);
        tb_addf(&b, ",");
        tb_item(&b, 2, "页7 邻接说明块", "repo-src", "p07r02", "snap-0003",
                "ocr-text", "\"dep-src-pages\"", "", SHA_P07R02);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "pg-7", "repo-album", "snap-0001",
                       "docB 第3页") == HOLO_COMP_OK;
        tb_free(&b);

        /* Diamond DAG: root -> left/right -> shared -> leaf. */
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "左支", "d-left");
        tb_addf(&b, ",");
        tb_comp_ref_item(&b, 2, "右支", "d-right");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "diamond-root", "repo-album", "snap-0001",
                       "菱形共享子图") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "left->shared", "d-shared");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "d-left", "repo-album", "snap-0001",
                       "左支") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "right->shared", "d-shared");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "d-right", "repo-album", "snap-0001",
                       "右支") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "shared->leaf", "d-leaf");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "d-shared", "repo-album", "snap-0001",
                       "共享子图") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "叶节点", "repo-src", "p07r02", "snap-0003",
                "ocr-text", "", "", SHA_P07R02);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "d-leaf", "repo-album", "snap-0001",
                       "叶") == HOLO_COMP_OK;
        tb_free(&b);

        /* Cycles: self, mutual, 3-cycle, and a ref->composition back-edge. */
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "自环", "cyc-self");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "cyc-self", "repo-album", "snap-0001",
                       "自环") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "a->b", "cyc-b");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "cyc-a", "repo-album", "snap-0001",
                       "互环 a") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "b->a", "cyc-a");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "cyc-b", "repo-album", "snap-0001",
                       "互环 b") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "0->1", "cyc-1");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "cyc-0", "repo-album", "snap-0001",
                       "三环 0") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "1->2", "cyc-2");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "cyc-1", "repo-album", "snap-0001",
                       "三环 1") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "2->0", "cyc-0");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "cyc-2", "repo-album", "snap-0001",
                       "三环 2") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_addf(&b,
                "{\"order\":1,\"note\":\"ref 子项回到祖先组合\",\"ref\":");
        tb_ref(&b, "repo-src", "node-p07r02", "snap-0003", "ocr-text");
        tb_addf(&b, ",\"children\":[{\"order\":1,\"note\":\"回到 cyc-ref\",");
        tb_addf(&b, "\"composition\":\"cyc-ref\"}]}");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "cyc-ref", "repo-album", "snap-0001",
                       "回边") == HOLO_COMP_OK;
        tb_free(&b);

        /* Budget fixtures. */
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "parent->child", "budget-child");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "budget-parent", "repo-album", "snap-0001",
                       "预算父") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "child leaf", "repo-src", "p07r02", "snap-0003",
                "ocr-text", "", "", SHA_P07R02);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "budget-child", "repo-album", "snap-0001",
                       "预算子") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "empty-comp", "repo-album", "snap-0001",
                       "空组合") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "single", "repo-src", "p07r02", "snap-0003",
                "ocr-text", "", "", SHA_P07R02);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "one-item", "repo-album", "snap-0001",
                       "单项") == HOLO_COMP_OK;
        tb_free(&b);

        /* Error fixtures (valid store; evaluation-time rejections). */
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "unknown object", "repo-src", "ghost-1", "snap-0003",
                "ocr-text", "", "", "");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "bad-ref", "repo-album", "snap-0001",
                       "未知目标") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "missing child composition", "no-such-comp");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "bad-comp", "repo-album", "snap-0001",
                       "未知子组合") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "undeclared dependency", "repo-album", "note-01",
                "snap-0001", "note", "\"dep-nope\"", "", SHA_NOTE);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "dep-unknown-comp", "repo-album",
                       "snap-0001", "未登记依赖") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "wrong pinned digest", "repo-src", "p07r02",
                "snap-0003", "ocr-text", "", "",
                "000000000000000000000000000000000000000000000000000000000000"
                "0000");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "pinned-bad", "repo-album", "snap-0001",
                       "错误摘要钉") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "promoted node", "repo-src", "node-p07r01",
                "snap-0003", "ocr-text", "", "", SHA_TEXT);
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "promo-item", "repo-album", "snap-0001",
                       "提升节点") == HOLO_COMP_OK;
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "dependency pin mismatch", "repo-album", "note-01",
                "snap-0001", "note", "\"dep-bad-pin\"", "", "");
        ITEMS_END(&b);
        ok &= put_comp(store, &b, "bad-pin-dep", "repo-album", "snap-0001",
                       "依赖摘要不匹配") == HOLO_COMP_OK;
        tb_free(&b);

        /* 120-level named composition chain: deep-000 -> ... -> deep-119. */
        for (i = 0; i < 120; i++) {
            char cid[32];
            char next[32];
            snprintf(cid, sizeof(cid), "deep-%03d", i);
            tb_init(&b);
            ITEMS_BEGIN(&b);
            if (i < 119) {
                snprintf(next, sizeof(next), "deep-%03d", i + 1);
                tb_comp_ref_item(&b, 1, "chain", next);
            } else {
                tb_item(&b, 1, "chain leaf", "repo-src", "p07r02",
                        "snap-0003", "ocr-text", "\"dep-src-pages\"", "",
                        SHA_P07R02);
            }
            ITEMS_END(&b);
            ok &= put_comp(store, &b, cid, "repo-album", "snap-0001",
                           "深链") == HOLO_COMP_OK;
            tb_free(&b);
        }

        ok &= put_see_also(store, "prov-cycle-0001", "repo-src", "p03r02",
                           "repo-src", "p07r01", "snap-0003") == 0;
        ok &= put_see_also(store, "prov-cycle-0002", "repo-src", "p07r01",
                           "repo-src", "p03r02", "snap-0003") == 0;
        ok &= put_see_also(store, "prov-unknown-0001", "repo-src", "p07r02",
                           "repo-src", "ghost-1", "snap-0003") == 0;
    }
    check("store fixture built", ok);
    *out = store;
    return ok ? 0 : -1;
}

/* ------------------------------------------------------------------------- */
/* Store lifecycle: create/open/reopen, format/corruption rejection           */
/* ------------------------------------------------------------------------- */
static void expect_open_file(const char *name, const char *format,
                             const char *manifest, HoloCompError want) {
    char dir[512];
    char path[640];
    HoloCompositionStore *store = NULL;
    char err[256];
    HoloCompError e;
    snprintf(dir, sizeof(dir), "%s/corrupt-%s", g_root, name);
    mkdir_or_die(dir);
    snprintf(path, sizeof(path), "%s/FORMAT", dir);
    if (format != NULL) {
        write_whole(path, format, strlen(format));
    }
    snprintf(path, sizeof(path), "%s/compositions.json", dir);
    if (manifest != NULL) {
        write_whole(path, manifest, strlen(manifest));
    }
    err[0] = '\0';
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    if (e != want) {
        printf("DETAIL %s: got %s [%s] want %s\n", name,
               holo_comp_error_name(e), err, holo_comp_error_name(want));
    }
    check(name, e == want && store == NULL);
    if (store != NULL) {
        holo_comp_close(store);
    }
}

static void test_store_lifecycle(void) {
    char dir[512];
    char path[640];
    HoloCompositionStore *store = NULL;
    HoloCompStats st;
    char err[256];
    HoloCompError e;
    char manifest_sha[65];
    char *manifest_before = NULL;
    size_t before_len = 0;

    /* Missing store with create=0 -> COMPOSITION_NOT_FOUND. */
    snprintf(dir, sizeof(dir), "%s/no-such-store", g_root);
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("open missing store -> COMPOSITION_NOT_FOUND",
          e == HOLO_COMP_ERR_COMPOSITION_NOT_FOUND && store == NULL);

    /* create=1 initialises FORMAT + empty manifest; reopen sees empty. */
    snprintf(dir, sizeof(dir), "%s/empty-store", g_root);
    mkdir_or_die(dir);
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("open create=1 on empty dir", e == HOLO_COMP_OK && store != NULL);
    memset(&st, 0, sizeof(st));
    check("empty store stats",
          store != NULL && holo_comp_stats(store, &st) == HOLO_COMP_OK &&
              st.compositions == 0 && st.dependencies == 0 &&
              st.provenance_edges == 0);
    if (store != NULL) {
        holo_comp_close(store);
    }
    snprintf(path, sizeof(path), "%s/FORMAT", dir);
    check("empty store FORMAT exists", path_exists(path));
    snprintf(path, sizeof(path), "%s/compositions.json", dir);
    check("empty store manifest exists", path_exists(path));
    store = NULL;
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("reopen empty store", e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        holo_comp_close(store);
    }

    /* A store is never reset by create=1. */
    mkdir_or_die(g_root);
    {
        char sdir[512];
        HoloCompositionStore *ms = NULL;
        snprintf(sdir, sizeof(sdir), "%s/main-store", g_root);
        check("build main store", build_store(sdir, 0, &ms) == 0);
        if (ms != NULL) {
            HoloCompComposeResult cr;
            memset(&cr, 0, sizeof(cr));
            /* create=1 on the populated store does not reset it */
            holo_comp_close(ms);
            ms = NULL;
            e = holo_comp_open(sdir, 1, &ms, err, sizeof(err));
            check("create=1 on populated store succeeds",
                  e == HOLO_COMP_OK && ms != NULL);
            check("create=1 kept compositions",
                  ms != NULL &&
                      holo_comp_compose(ms, NULL, "album-01", &cr, NULL, 0) ==
                          HOLO_COMP_ERR_INVALID_ARGUMENT);
            holo_comp_compose_result_clear(&cr);
            if (ms != NULL) {
                holo_comp_close(ms);
            }
        }
    }

    /* Corrupt/unknown definitions. */
    expect_open_file("format-unknown", "HOLOXYZ1\n",
                     "{\"format\":\"holo.composition-store.v1\"}\n",
                     HOLO_COMP_ERR_COMPOSITION_FORMAT_UNKNOWN);
    expect_open_file("manifest-format-unknown", "HOLOCOMP1\n",
                     "{\"format\":\"holo.composition-store.v2\"}\n",
                     HOLO_COMP_ERR_COMPOSITION_FORMAT_UNKNOWN);
    expect_open_file("manifest-missing", "HOLOCOMP1\n", NULL,
                     HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file("format-missing", NULL,
                     "{\"format\":\"holo.composition-store.v1\"}\n",
                     HOLO_COMP_ERR_COMPOSITION_FORMAT_UNKNOWN);
    expect_open_file("json-truncated", "HOLOCOMP1\n", "{\"format\":",
                     HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file("json-not-object", "HOLOCOMP1\n", "[]\n",
                     HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file("root-unknown-field", "HOLOCOMP1\n",
                     "{\"format\":\"holo.composition-store.v1\",\"extra\":1}\n",
                     HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file("root-format-missing", "HOLOCOMP1\n", "{}\n",
                     HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file(
        "auto-trigger", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"dependencies\":[],"
        "\"compositions\":[{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\","
        "\"items\":[],\"on_open\":true}]}\n",
        HOLO_COMP_ERR_AUTO_TRIGGER_FORBIDDEN);
    expect_open_file(
        "orchestration", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"dependencies\":[],"
        "\"compositions\":[{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\","
        "\"items\":[],\"pipeline\":[\"a\"]}]}\n",
        HOLO_COMP_ERR_ORCHESTRATION_FORBIDDEN);
    expect_open_file(
        "provenance-follow", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"provenance_edges\":["
        "{\"id\":\"e\",\"kind\":\"see_also\",\"follow\":\"current\","
        "\"from\":{\"repo\":\"r\",\"object\":\"a\"},"
        "\"to\":{\"format\":\"holo.object-ref.v1\",\"repo\":\"r\","
        "\"object\":\"b\",\"version\":{\"kind\":\"snapshot\",\"id\":\"s\"}}"
        "}]}\n",
        HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN);
    expect_open_file(
        "provenance-current-target", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"provenance_edges\":["
        "{\"id\":\"e\",\"kind\":\"see_also\","
        "\"from\":{\"repo\":\"r\",\"object\":\"a\"},"
        "\"to\":{\"format\":\"holo.object-ref.v1\",\"repo\":\"r\","
        "\"object\":\"b\",\"version\":{\"kind\":\"snapshot\","
        "\"id\":\"CURRENT\"}}}]}\n",
        HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN);
    expect_open_file(
        "duplicate-composition-id", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"compositions\":["
        "{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\",\"items\":[]},"
        "{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\",\"items\":[]}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file(
        "item-both-ref-and-comp", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"compositions\":["
        "{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\",\"items\":["
        "{\"order\":1,\"composition\":\"c\",\"ref\":{\"format\":"
        "\"holo.object-ref.v1\",\"repo\":\"r\",\"object\":\"o\","
        "\"version\":{\"kind\":\"snapshot\",\"id\":\"s\"}}}]}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file(
        "item-bad-order", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"compositions\":["
        "{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\",\"items\":["
        "{\"order\":2,\"composition\":\"c\"}]}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file(
        "item-unknown-field", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"compositions\":["
        "{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\",\"items\":["
        "{\"order\":1,\"composition\":\"c\",\"x\":1}]}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file(
        "item-children-on-composition", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"compositions\":["
        "{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\",\"items\":["
        "{\"order\":1,\"composition\":\"c\",\"children\":[]}]}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file(
        "dependency-kind-bad", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"dependencies\":["
        "{\"dep_id\":\"d\",\"kind\":\"remote-ftp\",\"repo\":\"r\","
        "\"anchor_ref\":{\"format\":\"holo.object-ref.v1\",\"repo\":\"r\","
        "\"object\":\"o\",\"version\":{\"kind\":\"snapshot\",\"id\":\"s\"}}"
        "}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file(
        "dependency-anchor-missing", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"dependencies\":["
        "{\"dep_id\":\"d\",\"kind\":\"local-text\",\"repo\":\"r\"}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT);
    expect_open_file(
        "composition-mutable-snapshot", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"compositions\":["
        "{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"CURRENT\","
        "\"items\":[]}]}\n",
        HOLO_COMP_ERR_MUTABLE_CURRENT_FORBIDDEN);
    expect_open_file(
        "children-on-repeated-ref", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"compositions\":["
        "{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\",\"items\":["
        "{\"order\":1,\"composition\":\"d\"},"
        "{\"order\":2,\"composition\":\"d\"}]},"
        "{\"id\":\"d\",\"repo\":\"r\",\"snapshot\":\"s\",\"items\":["
        "{\"order\":1,\"ref\":{\"format\":\"holo.object-ref.v1\","
        "\"repo\":\"r\",\"object\":\"o\",\"version\":{\"kind\":\"snapshot\","
        "\"id\":\"s\"}},\"children\":[{\"order\":1,\"ref\":{\"format\":"
        "\"holo.object-ref.v1\",\"repo\":\"r\",\"object\":\"p\","
        "\"version\":{\"kind\":\"snapshot\",\"id\":\"s\"}}}]},"
        "{\"order\":2,\"ref\":{\"format\":\"holo.object-ref.v1\","
        "\"repo\":\"r\",\"object\":\"o\",\"version\":{\"kind\":\"snapshot\","
        "\"id\":\"s\"}}}]}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT);

    /* Reopen the main store and check committed stats. */
    snprintf(dir, sizeof(dir), "%s/main-store", g_root);
    store = NULL;
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("reopen main store", e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        memset(&st, 0, sizeof(st));
        e = holo_comp_stats(store, &st);
        if (e != HOLO_COMP_OK || st.compositions != 149 ||
            st.dependencies != 5 || st.provenance_edges != 3) {
            printf("DETAIL stats: comps=%zu deps=%zu edges=%zu\n",
                   st.compositions, st.dependencies, st.provenance_edges);
        }
        check("main store stats: compositions/deps/edges",
              e == HOLO_COMP_OK && st.compositions == 149 &&
                  st.dependencies == 5 && st.provenance_edges == 3);
        if (st.items != 168 || st.ref_nodes != 13 ||
            st.comp_nodes != st.compositions) {
            printf("DETAIL stats2: items=%zu ref_nodes=%zu comp_nodes=%zu\n",
                   st.items, st.ref_nodes, st.comp_nodes);
        }
        check("main store stats: items/nodes",
              st.items == 168 && st.ref_nodes == 13 &&
                  st.comp_nodes == st.compositions);
        holo_comp_close(store);
    }

    /* Failed put leaves the manifest byte-identical (validate before write). */
    store = NULL;
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    if (store != NULL) {
        snprintf(path, sizeof(path), "%s/compositions.json", dir);
        file_sha(path, manifest_sha);
        read_whole(path, &manifest_before, &before_len);
        e = holo_comp_put_composition(
            store,
            "{\"id\":\"bad\",\"repo\":\"repo-album\",\"snapshot\":\"snap-0001\","
            "\"items\":[{\"order\":1,\"composition\":\"x\",\"ref\":{}}]}",
            err, sizeof(err));
        check("put invalid composition -> COMPOSITION_CORRUPT",
              e == HOLO_COMP_ERR_COMPOSITION_CORRUPT);
        e = holo_comp_put_composition(
            store,
            "{\"id\":\"bad2\",\"repo\":\"repo-album\",\"snapshot\":\"snap-0001\","
            "\"items\":[],\"trigger\":\"on_open\"}",
            err, sizeof(err));
        check("put composition with trigger -> AUTO_TRIGGER_FORBIDDEN",
              e == HOLO_COMP_ERR_AUTO_TRIGGER_FORBIDDEN);
        e = holo_comp_put_composition(
            store,
            "{\"id\":\"bad3\",\"repo\":\"repo-album\",\"snapshot\":\"snap-0001\","
            "\"items\":[],\"steps\":[\"a\"]}",
            err, sizeof(err));
        check("put composition with steps -> ORCHESTRATION_FORBIDDEN",
              e == HOLO_COMP_ERR_ORCHESTRATION_FORBIDDEN);
        e = holo_comp_put_dependency(
            store,
            "{\"dep_id\":\"bad-dep\",\"kind\":\"bogus\",\"repo\":\"repo-src\","
            "\"anchor_ref\":{\"format\":\"holo.object-ref.v1\","
            "\"repo\":\"repo-src\",\"object\":\"p07r01\","
            "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}}",
            err, sizeof(err));
        check("put bad dependency -> COMPOSITION_CORRUPT",
              e == HOLO_COMP_ERR_COMPOSITION_CORRUPT);
        e = holo_comp_put_provenance_edge(
            store,
            "{\"id\":\"e\",\"kind\":\"see_also\",\"follow\":\"latest\","
            "\"from\":{\"repo\":\"repo-src\",\"object\":\"p03r02\"},"
            "\"to\":{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
            "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
            "\"id\":\"snap-0003\"}}}",
            err, sizeof(err));
        check("put edge with follow -> PROVENANCE_FOLLOW_FORBIDDEN",
              e == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN);
        e = holo_comp_put_provenance_edge(
            store,
            "{\"id\":\"e2\",\"kind\":\"see_also\","
            "\"from\":{\"repo\":\"repo-src\",\"object\":\"p03r02\"},"
            "\"to\":{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
            "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
            "\"id\":\"CURRENT\"}}}",
            err, sizeof(err));
        check("put edge to CURRENT -> PROVENANCE_FOLLOW_FORBIDDEN",
              e == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN);
        /* F5: version.kind only allows snapshot/generation; other kinds are
         * VERSION_KIND_FORBIDDEN even when the kind names a mutable pointer.
         * A mutable id/generation under a valid kind is "following" -> 53. */
        {
            const char *bad_kinds[] = {"FALLBACK", "Fallback", "*", "current",
                                       "latest", "cursor", "volume"};
            size_t bk;
            for (bk = 0; bk < sizeof(bad_kinds) / sizeof(bad_kinds[0]); bk++) {
                char edge[512];
                char label[256];
                snprintf(edge, sizeof(edge),
                         "{\"id\":\"e-kind-%zu\",\"kind\":\"see_also\","
                         "\"from\":{\"repo\":\"repo-src\","
                         "\"object\":\"p03r02\"},"
                         "\"to\":{\"format\":\"holo.object-ref.v1\","
                         "\"repo\":\"repo-src\",\"object\":\"p07r01\","
                         "\"version\":{\"kind\":\"%s\"}}}",
                         bk, bad_kinds[bk]);
                e = holo_comp_put_provenance_edge(store, edge, err,
                                                  sizeof(err));
                snprintf(label, sizeof(label),
                         "put edge kind '%s' -> VERSION_KIND_FORBIDDEN",
                         bad_kinds[bk]);
                check(label, e == HOLO_COMP_ERR_VERSION_KIND_FORBIDDEN);
            }
        }
        {
            const char *bad_ids[] = {"CURRENT", "FALLBACK", "Fallback",
                                     "latest", "*"};
            size_t bi;
            for (bi = 0; bi < sizeof(bad_ids) / sizeof(bad_ids[0]); bi++) {
                char edge[512];
                char label[256];
                snprintf(edge, sizeof(edge),
                         "{\"id\":\"e-id-%zu\",\"kind\":\"see_also\","
                         "\"from\":{\"repo\":\"repo-src\","
                         "\"object\":\"p03r02\"},"
                         "\"to\":{\"format\":\"holo.object-ref.v1\","
                         "\"repo\":\"repo-src\",\"object\":\"p07r01\","
                         "\"version\":{\"kind\":\"snapshot\",\"id\":\"%s\"}}}",
                         bi, bad_ids[bi]);
                e = holo_comp_put_provenance_edge(store, edge, err,
                                                  sizeof(err));
                snprintf(label, sizeof(label),
                         "put edge snapshot id '%s' -> "
                         "PROVENANCE_FOLLOW_FORBIDDEN",
                         bad_ids[bi]);
                check(label, e == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN);
            }
        }
        e = holo_comp_put_provenance_edge(
            store,
            "{\"id\":\"e-gen-mut\",\"kind\":\"see_also\","
            "\"from\":{\"repo\":\"repo-src\",\"object\":\"p03r02\"},"
            "\"to\":{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
            "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
            "\"unit\":\"unit-docs\",\"generation\":\"fallback\"}}}",
            err, sizeof(err));
        check("put edge mutable generation -> PROVENANCE_FOLLOW_FORBIDDEN",
              e == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN);
        /* A put that parses but violates the store-wide node rule
         * (inline children on a reference node that already occurs as a
         * leaf) must roll back the in-memory mutation and keep the old
         * manifest: p03r02#ocr-text already occurs 4 times in album-01/02. */
        e = holo_comp_put_composition(
            store,
            "{\"id\":\"children-conflict\",\"repo\":\"repo-album\","
            "\"snapshot\":\"snap-0001\",\"items\":[{\"order\":1,"
            "\"pinned_sha256\":\"" SHA_TEXT "\",\"ref\":{\"format\":"
            "\"holo.object-ref.v1\",\"repo\":\"repo-src\",\"object\":"
            "\"p03r02\",\"version\":{\"kind\":\"snapshot\",\"id\":"
            "\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"}},"
            "\"children\":[{\"order\":1,\"ref\":{\"format\":"
            "\"holo.object-ref.v1\",\"repo\":\"repo-src\",\"object\":"
            "\"p07r02\",\"version\":{\"kind\":\"snapshot\",\"id\":"
            "\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"}}}]}]}",
            err, sizeof(err));
        check("put inline children on repeated ref node -> COMPOSITION_CORRUPT",
              e == HOLO_COMP_ERR_COMPOSITION_CORRUPT);
        {
            char manifest_after[65];
            char *after = NULL;
            size_t after_len = 0;
            file_sha(path, manifest_after);
            read_whole(path, &after, &after_len);
            check("failed puts left manifest byte-identical",
                  str_eq(manifest_sha, manifest_after) &&
                      before_len == after_len &&
                      memcmp(manifest_before, after, before_len) == 0);
            free(after);
        }
        /* The failed mutation is not visible on the handle either. */
        {
            HoloCompStats st3;
            memset(&st3, 0, sizeof(st3));
            check("rolled-back put is not visible in memory",
                  holo_comp_stats(store, &st3) == HOLO_COMP_OK &&
                      st3.compositions == 149);
        }
        /* Idempotent put: same composition yields the same manifest bytes. */
        e = holo_comp_put_composition(
            store,
            "{\"id\":\"empty-comp\",\"repo\":\"repo-album\","
            "\"snapshot\":\"snap-0001\",\"title\":\"空组合\",\"items\":[]}",
            err, sizeof(err));
        {
            char manifest_after[65];
            file_sha(path, manifest_after);
            check("idempotent put leaves manifest unchanged",
                  e == HOLO_COMP_OK && str_eq(manifest_sha, manifest_after));
        }
        holo_comp_close(store);
    }
    free(manifest_before);

    /* Atomic write failure: a directory blocks the temp name; old manifest
     * stays intact and the old composition remains visible. */
    {
        char sdir[512];
        char tmpdir[640];
        HoloCompositionStore *as = NULL;
        HoloCompComposeResult cr;
        char m1[65], m2[65];
        snprintf(sdir, sizeof(sdir), "%s/atomic-store", g_root);
        mkdir_or_die(sdir);
        e = holo_comp_open(sdir, 1, &as, err, sizeof(err));
        check("atomic store created", e == HOLO_COMP_OK && as != NULL);
        if (as != NULL) {
            e = holo_comp_put_composition(
                as,
                "{\"id\":\"keep\",\"repo\":\"repo-album\","
                "\"snapshot\":\"snap-0001\",\"items\":[{\"order\":1,"
                "\"note\":\"old\",\"composition\":\"keep\"}]}",
                err, sizeof(err));
            check("atomic store first put", e == HOLO_COMP_OK);
            snprintf(path, sizeof(path), "%s/compositions.json", sdir);
            file_sha(path, m1);
            snprintf(tmpdir, sizeof(tmpdir), "%s/%s", sdir,
                     HOLO_COMP_MANIFEST_TMP);
            make_dir(tmpdir);
            e = holo_comp_put_composition(
                as,
                "{\"id\":\"keep\",\"repo\":\"repo-album\","
                "\"snapshot\":\"snap-0001\",\"items\":[{\"order\":1,"
                "\"note\":\"new\",\"composition\":\"keep\"}]}",
                err, sizeof(err));
            check("put over blocked temp -> ATOMIC_WRITE_FAILED",
                  e == HOLO_COMP_ERR_ATOMIC_WRITE_FAILED);
            file_sha(path, m2);
            check("atomic failure kept old manifest", str_eq(m1, m2));
            memset(&cr, 0, sizeof(cr));
            e = holo_comp_compose(as, NULL, "keep", &cr, NULL, 0);
            /* no registry -> argument rejection; use the store only */
            holo_comp_compose_result_clear(&cr);
            holo_comp_close(as);
            holo_remove_tree_all(tmpdir);
            as = NULL;
            e = holo_comp_open(sdir, 0, &as, err, sizeof(err));
            check("atomic store reopens after failed write",
                  e == HOLO_COMP_OK && as != NULL);
            if (as != NULL) {
                HoloCompStats st2;
                memset(&st2, 0, sizeof(st2));
                check("atomic store still has 'keep'",
                      holo_comp_stats(as, &st2) == HOLO_COMP_OK &&
                          st2.compositions == 1);
                holo_comp_close(as);
            }
        }
    }
}

static HoloCompOccurrence *item_by_order(HoloCompComposeResult *r, int order) {
    size_t i;
    for (i = 0; i < r->item_count; i++) {
        if (r->items[i].order == order) {
            return &r->items[i];
        }
    }
    return NULL;
}

static HoloCompDepStatus *dep_by_id(HoloCompOccurrence *occ,
                                    const char *dep_id) {
    size_t i;
    for (i = 0; i < occ->dep_count; i++) {
        if (str_eq(occ->deps[i].dep_id, dep_id)) {
            return &occ->deps[i];
        }
    }
    return NULL;
}

static int note_is(const HoloCompOccurrence *occ, const char *want) {
    return occ != NULL && strcmp(occ->note, want) == 0;
}

static int selected_is(const HoloCompOccurrence *occ, const char *text) {
    size_t n;
    if (occ == NULL || occ->selected == NULL || text == NULL) {
        return 0;
    }
    n = strlen(text);
    return occ->selected_len == n &&
           memcmp(occ->selected, text, n) == 0 &&
           occ->selected[n] == '\0';
}

/* ------------------------------------------------------------------------- */
/* Compose: album-01 / album-02 offline, online, dependencies, errors         */
/* ------------------------------------------------------------------------- */
static void test_compose_offline(HoloCompositionStore *store,
                                 HoloObjRefRegistry *offline) {
    HoloCompComposeResult r;
    HoloCompOccurrence *it;
    HoloCompError e;
    char err[256];
    char reg_manifest[640];
    char store_manifest[640];
    char sha_reg_before[65], sha_blob_before[65], sha_store_before[65];
    char sha_reg_after[65], sha_blob_after[65], sha_store_after[65];

    snprintf(reg_manifest, sizeof(reg_manifest), "%s/registry/registry.json",
             g_root);
    snprintf(store_manifest, sizeof(store_manifest),
             "%s/main-store/compositions.json", g_root);
    file_sha(reg_manifest, sha_reg_before);
    {
        char blob[640];
        snprintf(blob, sizeof(blob), "%s/registry/blobs.chunk", g_root);
        file_sha(blob, sha_blob_before);
    }
    file_sha(store_manifest, sha_store_before);

    memset(&r, 0, sizeof(r));
    err[0] = '\0';
    e = holo_comp_compose(store, offline, "album-01", &r, err, sizeof(err));
    check("compose album-01 offline: return OK (partial)", e == HOLO_COMP_OK);
    check("compose album-01 offline: outcome partial",
          r.outcome == HOLO_COMP_OUTCOME_PARTIAL &&
              str_eq(holo_comp_outcome_name(r.outcome), "partial"));
    check("compose album-01 offline: no top-level error",
          r.error == HOLO_COMP_OK && str_eq(r.error_name, "OK"));
    check_str("compose album-01: composition id", r.composition, "album-01");
    check_str("compose album-01: owner repo", r.repo, "repo-album");
    check_str("compose album-01: snapshot", r.snapshot, "snap-0001");
    check_str("compose album-01: title", r.title,
              "疆域沿革合成图册（引用版）");
    check_eq_ll("compose album-01: 7 items", (long long)r.item_count, 7);
    check_eq_ll("compose album-01: 1 missing optional",
                (long long)r.missing_optional_count, 1);
    check("compose album-01: local readable", r.local_readable == 1);
    check("compose album-01: missing optional names dep-src-image-p4",
          r.missing_optional_count == 1 &&
              str_eq(r.missing_optional[0].dep_id, "dep-src-image-p4") &&
              r.missing_optional[0].error ==
                  HOLO_COMP_ERR_IMAGE_MISSING_PAGE_IMAGE &&
              r.missing_optional[0].item_order == 3 &&
              r.missing_optional[0].optional == 1 &&
              r.missing_optional[0].available == 0);

    it = item_by_order(&r, 1);
    check("album-01 #1: ok, p03r02, pinned SHAText",
          it != NULL && it->outcome == HOLO_COMP_OUTCOME_OK &&
              it->error == HOLO_COMP_OK && str_eq(it->object, "p03r02") &&
              str_eq(it->repo, "repo-src") && str_eq(it->facet, "ocr-text") &&
              it->pinned_matches == 1 &&
              str_eq(it->pinned_sha256, SHA_TEXT) &&
              str_eq(it->selected_sha256, SHA_TEXT) &&
              str_eq(it->content_sha256, SHA_TEXT));
    check("album-01 #1: selected bytes are G01 p03r02 text",
          selected_is(it, p03r02_text) && it->selected_len == 39);
    check("album-01 #1: local note preserved, source fixed",
          note_is(it, "重复区·页 3 版式（首次引用）") &&
              str_eq(it->version_kind, "snapshot") &&
              str_eq(it->version_value, "snap-0003") &&
              str_eq(it->resolved_snapshot, "snap-0003") &&
              str_eq(it->resolved_generation, "gen-0003") &&
              str_eq(it->source_status, "ok"));
    check("album-01 #1: required dep dep-src-pages available",
          it != NULL && it->dep_count == 1 &&
              dep_by_id(it, "dep-src-pages") != NULL &&
              dep_by_id(it, "dep-src-pages")->available == 1 &&
              dep_by_id(it, "dep-src-pages")->optional == 0);
    check("album-01 #1: path is the item label",
          it != NULL && str_eq(it->path, "repo-src/p03r02#ocr-text"));

    it = item_by_order(&r, 2);
    check("album-01 #2: ok p07r01, same text content",
          it != NULL && it->outcome == HOLO_COMP_OUTCOME_OK &&
              str_eq(it->object, "p07r01") && selected_is(it, p03r02_text) &&
              str_eq(it->selected_sha256, SHA_TEXT) &&
              it->pinned_matches == 1 &&
              note_is(it, "重复区·页 7 版式（搜索命中 520/561）"));

    it = item_by_order(&r, 3);
    check("album-01 #3: p04r01 text readable (missing image page)",
          it != NULL && it->outcome == HOLO_COMP_OUTCOME_OK &&
              str_eq(it->object, "p04r01") && selected_is(it, p04r01_text) &&
              str_eq(it->selected_sha256, SHA_P04R01) &&
              it->pinned_matches == 1);
    check("album-01 #3: optional dep-src-image-p4 missing, not blocking",
          it != NULL && it->dep_count == 2 &&
              dep_by_id(it, "dep-src-image-p4") != NULL &&
              dep_by_id(it, "dep-src-image-p4")->optional == 1 &&
              dep_by_id(it, "dep-src-image-p4")->available == 0 &&
              dep_by_id(it, "dep-src-image-p4")->error ==
                  HOLO_COMP_ERR_IMAGE_MISSING_PAGE_IMAGE);

    it = item_by_order(&r, 4);
    check("album-01 #4: external offline unavailable EXTERNAL_REPO_OFFLINE",
          it != NULL && it->outcome == HOLO_COMP_OUTCOME_UNAVAILABLE &&
              it->error == HOLO_COMP_ERR_EXTERNAL_REPO_OFFLINE &&
              str_eq(it->error_name, "EXTERNAL_REPO_OFFLINE") &&
              str_eq(it->object, "e01r01") &&
              str_eq(it->repo, "repo-ext") &&
              selected_is(it, ext_text) == 0 && it->selected == NULL &&
              it->pinned_matches == -1 &&
              str_eq(it->source_status, "external_repo_offline") &&
              str_eq(it->pinned_sha256, SHA_EXT));
    check("album-01 #4: offline external still names fixed source",
          it != NULL && str_eq(it->version_value, "snap-0001") &&
              str_eq(it->resolved_snapshot, "") &&
              note_is(it, "外仓插图（离线时明确不可用）"));

    it = item_by_order(&r, 5);
    check("album-01 #5: p07r02 ok",
          it != NULL && it->outcome == HOLO_COMP_OUTCOME_OK &&
              selected_is(it, p07r02_text) &&
              str_eq(it->selected_sha256, SHA_P07R02) &&
              note_is(it, "页 7 邻接说明块"));

    it = item_by_order(&r, 6);
    check("album-01 #6: p03r02 repeated, kept with its own note",
          it != NULL && it->outcome == HOLO_COMP_OUTCOME_OK &&
              str_eq(it->object, "p03r02") && selected_is(it, p03r02_text) &&
              str_eq(it->selected_sha256, SHA_TEXT) &&
              note_is(it, "重复区·页 3 版式（再次引用，不同标注）") &&
              it->duplicate == 0);
    check("album-01 #6: same node key as #1 (repeat, not a cycle)",
          it != NULL && item_by_order(&r, 1) != NULL &&
              str_eq(it->node_key, item_by_order(&r, 1)->node_key));

    it = item_by_order(&r, 7);
    check("album-01 #7: local note readable while external is offline",
          it != NULL && it->outcome == HOLO_COMP_OUTCOME_OK &&
              str_eq(it->repo, "repo-album") &&
              str_eq(it->object, "note-01") &&
              selected_is(it, note_text) && it->selected_len == 378 &&
              str_eq(it->selected_sha256, SHA_NOTE) &&
              it->pinned_matches == 1 &&
              note_is(it, "本仓自写说明（本地可读）"));

    /* --- album-02: same multiset reordered, different notes --- */
    {
        HoloCompComposeResult r1;
        HoloCompComposeResult r2;
        static const char *const want_order[7] = {
            "note-01", "p07r01", "p07r02", "p03r02",
            "e01r01",  "p04r01", "p03r02"};
        size_t i, j;
        int all_match = 1;
        int order_ok = 1;
        int notes_ok = 1;
        memset(&r1, 0, sizeof(r1));
        memset(&r2, 0, sizeof(r2));
        e = holo_comp_compose(store, offline, "album-01", &r1, NULL, 0);
        check("album-02 compare: album-01 still composes",
              e == HOLO_COMP_OK);
        e = holo_comp_compose(store, offline, "album-02", &r2, err,
                              sizeof(err));
        check("album-02 offline: partial", e == HOLO_COMP_OK &&
              r2.outcome == HOLO_COMP_OUTCOME_PARTIAL);
        check("album-02: 7 items, 1 unavailable (external order 5)",
              r2.item_count == 7 &&
                  item_by_order(&r2, 5) != NULL &&
                  item_by_order(&r2, 5)->outcome ==
                      HOLO_COMP_OUTCOME_UNAVAILABLE &&
                  item_by_order(&r2, 5)->error ==
                      HOLO_COMP_ERR_EXTERNAL_REPO_OFFLINE &&
                  r2.missing_optional_count == 1 &&
                  r2.missing_optional[0].item_order == 6);
        for (i = 0; i < 7; i++) {
            HoloCompOccurrence *o = item_by_order(&r2, (int)i + 1);
            if (o == NULL || !str_eq(o->object, want_order[i])) {
                order_ok = 0;
            }
        }
        check("album-02: reordered objects as specified", order_ok);
        notes_ok = item_by_order(&r2, 1) != NULL &&
                   note_is(item_by_order(&r2, 1), "重排：本仓说明前置") &&
                   item_by_order(&r2, 2) != NULL &&
                   note_is(item_by_order(&r2, 2), "重排：页 7 版式前置") &&
                   item_by_order(&r2, 7) != NULL &&
                   note_is(item_by_order(&r2, 7),
                           "重排：页 3 版式（再次引用，不同标注）");
        check("album-02: local notes changed by reorder", notes_ok);
        /* Same source digests and pins: match each album-02 item against an
         * album-01 item with the same (repo, object, facet). */
        for (i = 0; i < r2.item_count; i++) {
            HoloCompOccurrence *o2 = &r2.items[i];
            int found = 0;
            for (j = 0; j < r1.item_count; j++) {
                HoloCompOccurrence *o1 = &r1.items[j];
                if (str_eq(o1->repo, o2->repo) &&
                    str_eq(o1->object, o2->object) &&
                    str_eq(o1->facet, o2->facet)) {
                    found = 1;
                    if (!str_eq(o1->content_sha256, o2->content_sha256) ||
                        !str_eq(o1->selected_sha256, o2->selected_sha256) ||
                        !str_eq(o1->pinned_sha256, o2->pinned_sha256) ||
                        o1->pinned_matches != o2->pinned_matches ||
                        o1->outcome != o2->outcome ||
                        o1->error != o2->error) {
                        all_match = 0;
                    }
                    break;
                }
            }
            if (!found) {
                all_match = 0;
            }
        }
        check("album-02: reorder keeps source digests/pins/outcomes",
              all_match);
        check("album-02: order differs from album-01",
              !str_eq(r1.items[0].object, r2.items[0].object));
        check("album-02: local note + local pages still readable",
              r2.local_readable == 1 &&
                  selected_is(item_by_order(&r2, 1), note_text) &&
                  selected_is(item_by_order(&r2, 4), p03r02_text));
        holo_comp_compose_result_clear(&r1);
        holo_comp_compose_result_clear(&r2);
    }

    /* Evaluation is read-only: registry + store files byte-identical. */
    file_sha(reg_manifest, sha_reg_after);
    {
        char blob[640];
        snprintf(blob, sizeof(blob), "%s/registry/blobs.chunk", g_root);
        file_sha(blob, sha_blob_after);
    }
    file_sha(store_manifest, sha_store_after);
    check("evaluation left registry.json unchanged",
          str_eq(sha_reg_before, sha_reg_after));
    check("evaluation left blobs.chunk unchanged",
          str_eq(sha_blob_before, sha_blob_after));
    check("evaluation left store manifest unchanged",
          str_eq(sha_store_before, sha_store_after));

    holo_comp_compose_result_clear(&r);

    /* --- promo-item: A02 promoted_from edge is reported --- */
    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "promo-item", &r, NULL, 0);
    check("compose promo-item: ok", e == HOLO_COMP_OK &&
          r.outcome == HOLO_COMP_OUTCOME_OK && r.item_count == 1);
    it = item_by_order(&r, 1);
    check("promo-item: source fixed + promoted_from reported",
          it != NULL && it->outcome == HOLO_COMP_OUTCOME_OK &&
              str_eq(it->object, "node-p07r01") &&
              selected_is(it, p03r02_text) &&
              it->has_promoted_from == 1 &&
              str_eq(it->promoted_repo, "repo-src") &&
              str_eq(it->promoted_object, "p07r01") &&
              str_eq(it->promoted_facet, "ocr-text") &&
              str_eq(it->promoted_snapshot, "snap-0003") &&
              str_eq(it->promoted_sha256, SHA_TEXT));
    holo_comp_compose_result_clear(&r);

    /* --- error / rejection cases --- */
    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "no-such-composition", &r, err,
                          sizeof(err));
    check("compose unknown composition -> COMPOSITION_NOT_FOUND",
          e == HOLO_COMP_ERR_COMPOSITION_NOT_FOUND &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.error == HOLO_COMP_ERR_COMPOSITION_NOT_FOUND &&
              str_eq(r.error_name, "COMPOSITION_NOT_FOUND"));
    holo_comp_compose_result_clear(&r);

    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "bad-ref", &r, err, sizeof(err));
    check("compose unknown object -> rejected OBJECT_NOT_FOUND (K1 error kept)",
          e == HOLO_COMP_ERR_OBJECT_NOT_FOUND &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.error == HOLO_COMP_ERR_OBJECT_NOT_FOUND &&
              r.item_count == 1 &&
              r.items[0].outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.items[0].error == HOLO_COMP_ERR_OBJECT_NOT_FOUND &&
              r.local_readable == 0);
    holo_comp_compose_result_clear(&r);

    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "bad-comp", &r, err, sizeof(err));
    check("compose missing child composition -> rejected REFERENCE_UNKNOWN",
          e == HOLO_COMP_ERR_REFERENCE_UNKNOWN &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.item_count == 1 &&
              r.items[0].kind == HOLO_COMP_NODE_COMPOSITION &&
              str_eq(r.items[0].comp_id, "no-such-comp") &&
              r.items[0].outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.items[0].error == HOLO_COMP_ERR_REFERENCE_UNKNOWN);
    holo_comp_compose_result_clear(&r);

    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "dep-unknown-comp", &r, err,
                          sizeof(err));
    check("compose undeclared dependency -> rejected DEPENDENCY_UNKNOWN",
          e == HOLO_COMP_ERR_DEPENDENCY_UNKNOWN &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.error == HOLO_COMP_ERR_DEPENDENCY_UNKNOWN &&
              r.item_count == 1 &&
              r.items[0].outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.items[0].error == HOLO_COMP_ERR_DEPENDENCY_UNKNOWN &&
              r.items[0].dep_count == 1 &&
              str_eq(r.items[0].deps[0].dep_id, "dep-nope") &&
              r.items[0].deps[0].error ==
                  HOLO_COMP_ERR_DEPENDENCY_UNKNOWN);
    holo_comp_compose_result_clear(&r);

    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "pinned-bad", &r, err, sizeof(err));
    check("compose pinned digest mismatch -> rejected DIGEST_MISMATCH",
          e == HOLO_COMP_ERR_DIGEST_MISMATCH &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.item_count == 1 &&
              r.items[0].error == HOLO_COMP_ERR_DIGEST_MISMATCH &&
              r.items[0].pinned_matches == 0 &&
              r.items[0].selected != NULL &&
              str_eq(r.items[0].selected_sha256, SHA_P07R02));
    holo_comp_compose_result_clear(&r);

    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "bad-pin-dep", &r, err, sizeof(err));
    check("compose dependency content pin mismatch -> DIGEST_MISMATCH",
          e == HOLO_COMP_ERR_DIGEST_MISMATCH &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.items[0].dep_count == 1 &&
              str_eq(r.items[0].deps[0].dep_id, "dep-bad-pin") &&
              r.items[0].deps[0].error == HOLO_COMP_ERR_DIGEST_MISMATCH &&
              r.items[0].outcome == HOLO_COMP_OUTCOME_REJECTED);
    holo_comp_compose_result_clear(&r);

    /* Mixed-repo composition: same content in two repos is two objects, not
     * a duplicate reference; all items ok -> outcome ok. */
    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "cross-repo", &r, err, sizeof(err));
    check("compose cross-repo offline: ok, 3 repos, no missing deps",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_OK &&
              r.error == HOLO_COMP_OK && r.item_count == 3 &&
              r.missing_optional_count == 0 && r.local_readable == 1);
    check("cross-repo: mirror-0001 and p07r01 share content but differ as nodes",
          str_eq(r.items[0].repo, "repo-other") &&
              str_eq(r.items[0].object, "mirror-0001") &&
              str_eq(r.items[1].repo, "repo-src") &&
              str_eq(r.items[1].object, "p07r01") &&
              selected_is(&r.items[0], p03r02_text) &&
              selected_is(&r.items[1], p03r02_text) &&
              str_eq(r.items[0].selected_sha256, SHA_TEXT) &&
              str_eq(r.items[1].selected_sha256, SHA_TEXT) &&
              !str_eq(r.items[0].node_key, r.items[1].node_key) &&
              str_eq(r.items[1].resolved_generation, "gen-0003") &&
              r.items[0].has_promoted_from == 0);
    check("cross-repo: local note readable",
          selected_is(&r.items[2], note_text) &&
              str_eq(r.items[2].repo, "repo-album"));
    holo_comp_compose_result_clear(&r);

    /* Fixed source pinned by generation (unit-docs@gen-0003). */
    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "gen-item", &r, err, sizeof(err));
    check("compose gen-item: generation-pinned source resolved",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_OK &&
              r.item_count == 1 &&
              r.items[0].outcome == HOLO_COMP_OUTCOME_OK &&
              str_eq(r.items[0].version_kind, "generation") &&
              str_eq(r.items[0].version_value, "unit-docs@gen-0003") &&
              str_eq(r.items[0].resolved_generation, "gen-0003") &&
              selected_is(&r.items[0], p03r02_text) &&
              r.items[0].pinned_matches == 1);
    holo_comp_compose_result_clear(&r);

    /* Compose is one level: a self-referential composition's own item is a
     * child composition that exists, so compose itself does not recurse. */
    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "cyc-self", &r, err, sizeof(err));
    check("compose cyc-self: one level, does not recurse (ok)",
          e == HOLO_COMP_OK && r.item_count == 1 &&
              r.items[0].kind == HOLO_COMP_NODE_COMPOSITION &&
              str_eq(r.items[0].comp_id, "cyc-self") &&
              r.items[0].outcome == HOLO_COMP_OUTCOME_OK);
    holo_comp_compose_result_clear(&r);
}

static void test_compose_online(HoloCompositionStore *store,
                                HoloObjRefRegistry *online) {
    HoloCompComposeResult r;
    HoloCompOccurrence *it;
    HoloCompError e;
    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, online, "album-01", &r, NULL, 0);
    check("compose album-01 online: degraded", e == HOLO_COMP_OK &&
          r.outcome == HOLO_COMP_OUTCOME_DEGRADED &&
          r.error == HOLO_COMP_OK);
    check("compose album-01 online: all 7 items ok",
          r.item_count == 7 &&
              r.items[0].outcome == HOLO_COMP_OUTCOME_OK &&
              r.items[1].outcome == HOLO_COMP_OUTCOME_OK &&
              r.items[2].outcome == HOLO_COMP_OUTCOME_OK &&
              r.items[3].outcome == HOLO_COMP_OUTCOME_OK &&
              r.items[4].outcome == HOLO_COMP_OUTCOME_OK &&
              r.items[5].outcome == HOLO_COMP_OUTCOME_OK &&
              r.items[6].outcome == HOLO_COMP_OUTCOME_OK);
    it = item_by_order(&r, 4);
    check("online external item 4: readable e01r01 bytes, pinned",
          it != NULL && selected_is(it, ext_text) && it->selected_len == 19 &&
              str_eq(it->selected_sha256, SHA_EXT) &&
              it->pinned_matches == 1 &&
              str_eq(it->source_status, "ok"));
    check("online: only missing optional is p4 image",
          r.missing_optional_count == 1 &&
              str_eq(r.missing_optional[0].dep_id, "dep-src-image-p4") &&
              r.missing_optional[0].error ==
                  HOLO_COMP_ERR_IMAGE_MISSING_PAGE_IMAGE &&
              r.missing_optional[0].item_order == 3);
    check("online: local readable + note readable",
          r.local_readable == 1 &&
              selected_is(item_by_order(&r, 7), note_text));
    holo_comp_compose_result_clear(&r);
}

static void test_missing_dep(void) {
    char sdir[512];
    char regdir[512];
    HoloCompositionStore *store = NULL;
    HoloObjRefRegistry *offline = NULL;
    HoloCompComposeResult r;
    HoloCompError e;
    char err[256];
    snprintf(sdir, sizeof(sdir), "%s/missing-store", g_root);
    snprintf(regdir, sizeof(regdir), "%s/registry", g_root);
    check("build missing-dependency store", build_store(sdir, 1, &store) == 0);
    e = holo_objref_open(regdir, 0, &offline, NULL, 0);
    check("reopen offline registry", e == HOLO_OBJREF_OK);
    if (store == NULL || offline == NULL) {
        if (store != NULL) {
            holo_comp_close(store);
        }
        if (offline != NULL) {
            holo_objref_close(offline);
        }
        return;
    }
    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, offline, "album-01", &r, err, sizeof(err));
    check("compose missing-required-dep: partial",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_PARTIAL);
    check("missing-dep: items 1,2,3,5,6 REQUIRED_DEPENDENCY_MISSING",
          r.item_count == 7 &&
              item_by_order(&r, 1)->error ==
                  HOLO_COMP_ERR_REQUIRED_DEPENDENCY_MISSING &&
              item_by_order(&r, 2)->error ==
                  HOLO_COMP_ERR_REQUIRED_DEPENDENCY_MISSING &&
              item_by_order(&r, 3)->error ==
                  HOLO_COMP_ERR_REQUIRED_DEPENDENCY_MISSING &&
              item_by_order(&r, 5)->error ==
                  HOLO_COMP_ERR_REQUIRED_DEPENDENCY_MISSING &&
              item_by_order(&r, 6)->error ==
                  HOLO_COMP_ERR_REQUIRED_DEPENDENCY_MISSING);
    check("missing-dep: items 1,2,3,5,6 unavailable",
          item_by_order(&r, 1)->outcome == HOLO_COMP_OUTCOME_UNAVAILABLE &&
              item_by_order(&r, 2)->outcome ==
                  HOLO_COMP_OUTCOME_UNAVAILABLE &&
              item_by_order(&r, 3)->outcome ==
                  HOLO_COMP_OUTCOME_UNAVAILABLE &&
              item_by_order(&r, 5)->outcome ==
                  HOLO_COMP_OUTCOME_UNAVAILABLE &&
              item_by_order(&r, 6)->outcome ==
                  HOLO_COMP_OUTCOME_UNAVAILABLE &&
              item_by_order(&r, 1)->selected == NULL);
    check("missing-dep: item 4 external offline (not REQUIRED_DEPENDENCY)",
          item_by_order(&r, 4)->outcome == HOLO_COMP_OUTCOME_UNAVAILABLE &&
              item_by_order(&r, 4)->error ==
                  HOLO_COMP_ERR_EXTERNAL_REPO_OFFLINE);
    check("missing-dep: local note item 7 still readable",
          item_by_order(&r, 7)->outcome == HOLO_COMP_OUTCOME_OK &&
              selected_is(item_by_order(&r, 7), note_text));
    check("missing-dep: local_readable; no optional evaluated on blocked items",
          r.local_readable == 1 && r.missing_optional_count == 0 &&
              item_by_order(&r, 3)->dep_count == 1);
    holo_comp_compose_result_clear(&r);
    holo_comp_close(store);
    holo_objref_close(offline);
}

/* External repo present but unmounted: A02 reports REPO_NOT_MOUNTED (an
 * explicit unavailable reason distinct from external/offline); the item stays
 * unavailable, local items and note stay readable, composition is partial. */
static void test_compose_unmounted(HoloCompositionStore *store,
                                   HoloObjRefRegistry *unmounted) {
    HoloCompComposeResult r;
    HoloCompOccurrence *it;
    HoloCompError e;
    memset(&r, 0, sizeof(r));
    e = holo_comp_compose(store, unmounted, "album-01", &r, NULL, 0);
    check("compose album-01 with external unmounted: partial",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_PARTIAL &&
              r.item_count == 7);
    it = item_by_order(&r, 4);
    check("unmounted external item: unavailable REPO_NOT_MOUNTED, no bytes",
          it != NULL && it->outcome == HOLO_COMP_OUTCOME_UNAVAILABLE &&
              it->error == HOLO_COMP_ERR_REPO_NOT_MOUNTED &&
              str_eq(it->error_name, "REPO_NOT_MOUNTED") &&
              str_eq(it->source_status, "repo_not_mounted") &&
              it->selected == NULL &&
              str_eq(it->pinned_sha256, SHA_EXT));
    check("unmounted external: local pages + note readable, optional missing",
          r.local_readable == 1 &&
              selected_is(item_by_order(&r, 1), p03r02_text) &&
              selected_is(item_by_order(&r, 6), p03r02_text) &&
              selected_is(item_by_order(&r, 7), note_text) &&
              r.missing_optional_count == 1 &&
              str_eq(r.missing_optional[0].dep_id, "dep-src-image-p4"));
    holo_comp_compose_result_clear(&r);
}

/* Replace/reorder a composition in place: source bytes/digests never move. */
static void test_reorder_in_place(void) {
    char sdir[512];
    char regdir[512];
    char path[640];
    HoloCompositionStore *store = NULL;
    HoloObjRefRegistry *offline = NULL;
    HoloCompComposeResult before;
    HoloCompComposeResult after;
    TBuf b;
    char sha_reg_before[65], sha_reg_after[65];
    char sha_blob_before[65], sha_blob_after[65];
    HoloCompError e;
    int same = 1;
    size_t i, j;
    const char *rp = "\"dep-src-pages\"";

    snprintf(sdir, sizeof(sdir), "%s/reorder-store", g_root);
    snprintf(regdir, sizeof(regdir), "%s/registry", g_root);
    check("build reorder store", build_store(sdir, 0, &store) == 0);
    e = holo_objref_open(regdir, 0, &offline, NULL, 0);
    check("reopen offline registry (reorder)", e == HOLO_OBJREF_OK);
    if (store == NULL || offline == NULL) {
        if (store != NULL) {
            holo_comp_close(store);
        }
        if (offline != NULL) {
            holo_objref_close(offline);
        }
        return;
    }
    snprintf(path, sizeof(path), "%s/registry/registry.json", g_root);
    file_sha(path, sha_reg_before);
    snprintf(path, sizeof(path), "%s/registry/blobs.chunk", g_root);
    file_sha(path, sha_blob_before);

    memset(&before, 0, sizeof(before));
    e = holo_comp_compose(store, offline, "album-01", &before, NULL, 0);
    check("reorder: original album-01 composes",
          e == HOLO_COMP_OK && before.outcome == HOLO_COMP_OUTCOME_PARTIAL);

    /* Reorder album-01 in place: old order 7,6,5,4,3,2,1 becomes 1..7. */
    tb_init(&b);
    ITEMS_BEGIN(&b);
    tb_item(&b, 1, "重排：本仓自写说明（本地可读）", "repo-album", "note-01",
            "snap-0001", "note", "\"dep-local-note\"", "", SHA_NOTE);
    tb_addf(&b, ",");
    tb_item(&b, 2, "重排：重复区·页 3 版式（再次引用，不同标注）", "repo-src",
            "p03r02", "snap-0003", "ocr-text", rp, "", SHA_TEXT);
    tb_addf(&b, ",");
    tb_item(&b, 3, "重排：页 7 邻接说明块", "repo-src", "p07r02",
            "snap-0003", "ocr-text", rp, "", SHA_P07R02);
    tb_addf(&b, ",");
    tb_item(&b, 4, "重排：外仓插图（离线时明确不可用）", "repo-ext", "e01r01",
            "snap-0001", "ocr-text", "\"dep-ext-pages\"", "", SHA_EXT);
    tb_addf(&b, ",");
    tb_item(&b, 5, "重排：缺图页文字（仅文本可读）", "repo-src", "p04r01",
            "snap-0003", "ocr-text", rp, "\"dep-src-image-p4\"",
            SHA_P04R01);
    tb_addf(&b, ",");
    tb_item(&b, 6, "重排：重复区·页 7 版式（搜索命中 520/561）", "repo-src",
            "p07r01", "snap-0003", "ocr-text", rp, "", SHA_TEXT);
    tb_addf(&b, ",");
    tb_item(&b, 7, "重排：重复区·页 3 版式（首次引用）", "repo-src",
            "p03r02", "snap-0003", "ocr-text", rp, "", SHA_TEXT);
    ITEMS_END(&b);
    e = put_comp(store, &b, "album-01", "repo-album", "snap-0001",
                 "疆域沿革合成图册（原地重排版）");
    check("reorder: replace album-01 in place succeeds", e == HOLO_COMP_OK);
    tb_free(&b);

    memset(&after, 0, sizeof(after));
    e = holo_comp_compose(store, offline, "album-01", &after, NULL, 0);
    check("reorder: replaced album-01 composes (partial, 7 items)",
          e == HOLO_COMP_OK &&
              after.outcome == HOLO_COMP_OUTCOME_PARTIAL &&
              after.item_count == 7);
    check("reorder: new order starts with note-01, ends with p03r02",
          after.item_count == 7 && str_eq(after.items[0].object, "note-01") &&
              str_eq(after.items[6].object, "p03r02"));
    /* Every source digest/pin survives reorder; the multiset matches. */
    for (i = 0; i < after.item_count; i++) {
        HoloCompOccurrence *o2 = &after.items[i];
        int found = 0;
        for (j = 0; j < before.item_count; j++) {
            HoloCompOccurrence *o1 = &before.items[j];
            if (str_eq(o1->repo, o2->repo) && str_eq(o1->object, o2->object) &&
                str_eq(o1->facet, o2->facet)) {
                found = 1;
                if (!str_eq(o1->content_sha256, o2->content_sha256) ||
                    !str_eq(o1->selected_sha256, o2->selected_sha256) ||
                    !str_eq(o1->pinned_sha256, o2->pinned_sha256) ||
                    o1->pinned_matches != o2->pinned_matches ||
                    o1->outcome != o2->outcome || o1->error != o2->error) {
                    same = 0;
                }
                break;
            }
        }
        if (!found) {
            same = 0;
        }
    }
    check("reorder: source digests/pins/outcomes unchanged per object", same);
    check("reorder: local note still readable after reorder",
          selected_is(item_by_order(&after, 1), note_text) &&
              after.local_readable == 1);
    snprintf(path, sizeof(path), "%s/registry/registry.json", g_root);
    file_sha(path, sha_reg_after);
    snprintf(path, sizeof(path), "%s/registry/blobs.chunk", g_root);
    file_sha(path, sha_blob_after);
    check("reorder: A02 registry.json untouched", str_eq(sha_reg_before, sha_reg_after));
    check("reorder: A02 blobs.chunk untouched",
          str_eq(sha_blob_before, sha_blob_after));
    holo_comp_compose_result_clear(&before);
    holo_comp_compose_result_clear(&after);
    holo_comp_close(store);
    holo_objref_close(offline);
}

static HoloCompTraverseRequest mkreq(const char *start, long long max_depth,
                                     int has_nodes, long long max_nodes,
                                     long long page_nodes, long long page_bytes,
                                     const char *cursor) {
    HoloCompTraverseRequest r;
    memset(&r, 0, sizeof(r));
    r.start = start;
    r.max_depth = max_depth;
    r.has_max_nodes = has_nodes;
    r.max_nodes = max_nodes;
    r.page_nodes = page_nodes;
    r.page_bytes = page_bytes;
    r.cursor = cursor;
    return r;
}

typedef struct {
    char node_key[HOLO_COMP_MAX_KEY];
    char note[HOLO_COMP_MAX_NOTE];
    char selected_sha[65];
    int depth;
    int order;
    int kind;
    int dup;
    int cycle_back;
    size_t visit;
    int outcome;
    int error;
} OccSummary;

static void summarise(const HoloCompTraverseResult *r, OccSummary *out,
                      size_t cap) {
    size_t i;
    for (i = 0; i < r->occurrence_count && i < cap; i++) {
        const HoloCompOccurrence *o = &r->occurrences[i];
        memset(&out[i], 0, sizeof(out[i]));
        strncpy(out[i].node_key, o->node_key, sizeof(out[i].node_key) - 1);
        strncpy(out[i].note, o->note, sizeof(out[i].note) - 1);
        strncpy(out[i].selected_sha, o->selected_sha256,
                sizeof(out[i].selected_sha) - 1);
        out[i].depth = o->depth;
        out[i].order = o->order;
        out[i].kind = (int)o->kind;
        out[i].dup = o->duplicate;
        out[i].cycle_back = o->cycle_back_edge;
        out[i].visit = o->visit;
        out[i].outcome = (int)o->outcome;
        out[i].error = (int)o->error;
    }
}

/* ------------------------------------------------------------------------- */
/* Traverse: album-01 offline                                                 */
/* ------------------------------------------------------------------------- */
static void test_traverse_album(HoloCompositionStore *store,
                                HoloObjRefRegistry *offline) {
    HoloCompTraverseRequest req;
    HoloCompTraverseResult r;
    HoloCompError e;
    size_t i;
    memset(&r, 0, sizeof(r));
    req = mkreq("album-01", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("traverse album-01 offline: partial, complete",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_PARTIAL &&
              r.complete == 1 && r.has_more == 0 &&
              r.next_cursor == NULL);
    check_eq_ll("traverse album-01: 8 occurrences (start + 7 items)",
                (long long)r.occurrence_count, 8);
    check_eq_ll("traverse album-01: visits=8", r.visits, 8);
    check("traverse album-01: cycle_found=0", r.cycle_found == 0);
    check("traverse album-01: duplicate reach = p03r02#ocr-text",
          r.duplicate_reach_count == 1 &&
              str_eq(r.duplicate_reaches[0], "repo-src/p03r02#ocr-text"));
    check("traverse album-01: start occurrence",
          r.occurrences[0].kind == HOLO_COMP_NODE_COMPOSITION &&
              r.occurrences[0].depth == 0 && r.occurrences[0].order == 0 &&
              str_eq(r.occurrences[0].comp_id, "album-01") &&
              str_eq(r.occurrences[0].path, "album-01") &&
              str_eq(r.occurrences[0].node_key, "C:album-01") &&
              r.occurrences[0].outcome == HOLO_COMP_OUTCOME_OK &&
              note_is(&r.occurrences[0], "疆域沿革合成图册（引用版）"));
    for (i = 0; i < 7; i++) {
        const HoloCompOccurrence *o = &r.occurrences[i + 1];
        if (o->order != (int)i + 1 || o->depth != 1) {
            printf("DETAIL album-01 occ %zu: order=%d depth=%d\n", i, o->order,
                   o->depth);
        }
    }
    check("traverse album-01: items at depth 1, order 1..7",
          r.occurrences[1].order == 1 && r.occurrences[7].order == 7 &&
              r.occurrences[1].depth == 1 && r.occurrences[7].depth == 1);
    check("traverse album-01: #1 note + bytes + path",
          note_is(&r.occurrences[1], "重复区·页 3 版式（首次引用）") &&
              selected_is(&r.occurrences[1], p03r02_text) &&
              str_eq(r.occurrences[1].path,
                     "album-01 > repo-src/p03r02#ocr-text") &&
              r.occurrences[1].duplicate == 0);
    check("traverse album-01: #6 repeated p03r02 kept, marked duplicate",
          note_is(&r.occurrences[6],
                  "重复区·页 3 版式（再次引用，不同标注）") &&
              selected_is(&r.occurrences[6], p03r02_text) &&
              r.occurrences[6].duplicate == 1 &&
              r.occurrences[6].outcome == HOLO_COMP_OUTCOME_OK &&
              str_eq(r.occurrences[6].node_key,
                     r.occurrences[1].node_key));
    check("traverse album-01: #4 external unavailable, no bytes",
          r.occurrences[4].outcome == HOLO_COMP_OUTCOME_UNAVAILABLE &&
              r.occurrences[4].error ==
                  HOLO_COMP_ERR_EXTERNAL_REPO_OFFLINE &&
              r.occurrences[4].selected == NULL &&
              str_eq(r.occurrences[4].source_status,
                     "external_repo_offline") &&
              note_is(&r.occurrences[4], "外仓插图（离线时明确不可用）"));
    check("traverse album-01: #3 missing optional recorded",
          r.missing_optional_count == 1 &&
              str_eq(r.missing_optional[0].dep_id, "dep-src-image-p4") &&
              r.missing_optional[0].item_order == 3);
    check("traverse album-01: #7 local note readable",
          selected_is(&r.occurrences[7], note_text) &&
              str_eq(r.occurrences[7].selected_sha256, SHA_NOTE));
    holo_comp_traverse_result_clear(&r);
}

/* ------------------------------------------------------------------------- */
/* Traverse: deep chain, diamond, paging equality                             */
/* ------------------------------------------------------------------------- */
static void test_traverse_deep(HoloCompositionStore *store,
                               HoloObjRefRegistry *offline) {
    HoloCompTraverseRequest req;
    HoloCompTraverseResult r;
    HoloCompError e;
    OccSummary *one = NULL;
    size_t one_count = 0;
    size_t i;

    /* --- doc-A: doc -> page comp -> region image (with page image child) ->
     *     page image repeated; and page -> text leaves --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("doc-A", 200, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("traverse doc-A: ok, complete", e == HOLO_COMP_OK &&
          r.outcome == HOLO_COMP_OUTCOME_OK && r.complete == 1 &&
          r.has_more == 0);
    check_eq_ll("doc-A: 8 occurrences", (long long)r.occurrence_count, 8);
    check_eq_ll("doc-A: visits=8", r.visits, 8);
    check("doc-A: duplicate reach = page-0003#page-image",
          r.duplicate_reach_count == 1 &&
              str_eq(r.duplicate_reaches[0],
                     "repo-src/page-0003#page-image"));
    {
        static const char *const want_path[8] = {
            "doc-A",
            "doc-A > pg-3",
            "doc-A > pg-3 > repo-src/p03r02#region-image",
            "doc-A > pg-3 > repo-src/p03r02#region-image > "
            "repo-src/page-0003#page-image",
            "doc-A > pg-3 > repo-src/page-0003#page-image",
            "doc-A > pg-7",
            "doc-A > pg-7 > repo-src/p07r01#ocr-text",
            "doc-A > pg-7 > repo-src/p07r02#ocr-text"};
        static const int want_depth[8] = {0, 1, 2, 3, 2, 1, 2, 2};
        static const int want_dup[8] = {0, 0, 0, 0, 1, 0, 0, 0};
        int paths_ok = r.occurrence_count == 8;
        for (i = 0; i < 8 && paths_ok; i++) {
            if (!str_eq(r.occurrences[i].path, want_path[i]) ||
                r.occurrences[i].depth != want_depth[i] ||
                r.occurrences[i].duplicate != want_dup[i]) {
                printf("DETAIL doc-A occ %zu: path='%s' depth=%d dup=%d\n", i,
                       r.occurrences[i].path, r.occurrences[i].depth,
                       r.occurrences[i].duplicate);
                paths_ok = 0;
            }
        }
        check("doc-A: pre-order, depths, duplicate flags and paths", paths_ok);
    }
    check("doc-A: region image child bytes (crop) + pin",
          r.occurrences[2].kind == HOLO_COMP_NODE_REF &&
              str_eq(r.occurrences[2].object, "p03r02") &&
              str_eq(r.occurrences[2].facet, "region-image") &&
              r.occurrences[2].selected_len == 12 &&
              str_eq(r.occurrences[2].selected_sha256, SHA_CROP) &&
              r.occurrences[2].pinned_matches == 1 &&
              note_is(&r.occurrences[2], "区域图（含子项：页图）"));
    check("doc-A: inline child page image bytes + pin",
          r.occurrences[3].kind == HOLO_COMP_NODE_REF &&
              str_eq(r.occurrences[3].object, "page-0003") &&
              r.occurrences[3].selected_len == 48 &&
              str_eq(r.occurrences[3].selected_sha256, SHA_IMG) &&
              r.occurrences[3].pinned_matches == 1 &&
              note_is(&r.occurrences[3], "页图（子项）") &&
              r.occurrences[3].order == 1);
    check("doc-A: repeated page image has its own note/order, same node",
          r.occurrences[4].duplicate == 1 &&
              note_is(&r.occurrences[4], "页图（再次引用）") &&
              r.occurrences[4].order == 2 &&
              str_eq(r.occurrences[4].node_key,
                     r.occurrences[3].node_key) &&
              selected_is(&r.occurrences[4], "") == 0 &&
              r.occurrences[4].selected_len == 48);
    check("doc-A: pg-7 text leaves (pinned, source fixed)",
          str_eq(r.occurrences[6].object, "p07r01") &&
              selected_is(&r.occurrences[6], p03r02_text) &&
              r.occurrences[6].pinned_matches == 1 &&
              str_eq(r.occurrences[6].resolved_snapshot, "snap-0003") &&
              str_eq(r.occurrences[7].object, "p07r02") &&
              selected_is(&r.occurrences[7], p07r02_text));
    holo_comp_traverse_result_clear(&r);

    /* --- 120-level composition chain, one-shot --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("deep-000", 200, 1, 1000, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("traverse deep-000 one-shot: ok complete",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_OK &&
              r.complete == 1 && r.has_more == 0 && r.next_cursor == NULL);
    check_eq_ll("deep-000: 121 occurrences", (long long)r.occurrence_count,
                121);
    check_eq_ll("deep-000: visits=121", r.visits, 121);
    check("deep-000: depth 0..120, leaf text at 120",
          r.occurrences[0].depth == 0 &&
              r.occurrences[119].depth == 119 &&
              r.occurrences[120].depth == 120 &&
              r.occurrences[119].kind == HOLO_COMP_NODE_COMPOSITION &&
              str_eq(r.occurrences[119].comp_id, "deep-119") &&
              r.occurrences[120].kind == HOLO_COMP_NODE_REF &&
              str_eq(r.occurrences[120].object, "p07r02") &&
              selected_is(&r.occurrences[120], p07r02_text) &&
              r.occurrences[120].pinned_matches == 1);
    check("deep-000: no duplicates", r.duplicate_reach_count == 0);
    one_count = r.occurrence_count;
    one = (OccSummary *)calloc(one_count, sizeof(OccSummary));
    if (one == NULL) {
        check("deep-000: summary allocation", 0);
        holo_comp_traverse_result_clear(&r);
        return;
    }
    summarise(&r, one, one_count);
    holo_comp_traverse_result_clear(&r);

    /* --- paginate deep-000 with page_nodes=1; each call resumes exactly --- */
    {
        size_t collected = 0;
        int pages = 0;
        int cursor_ok = 1;
        int compare_ok = 1;
        char *cursor = NULL;
        int first = 1;
        OccSummary *paged =
            (OccSummary *)calloc(one_count, sizeof(OccSummary));
        while (pages < 300) {
            HoloCompTraverseRequest pr =
                mkreq("deep-000", 200, 1, 1000, 1, 0,
                      first ? NULL : cursor);
            memset(&r, 0, sizeof(r));
            e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
            first = 0;
            pages++;
            if (e != HOLO_COMP_OK) {
                printf("DETAIL deep page %d: %s\n", pages,
                       holo_comp_error_name(e));
                cursor_ok = 0;
                holo_comp_traverse_result_clear(&r);
                break;
            }
            if (r.cycle_found || r.outcome == HOLO_COMP_OUTCOME_REJECTED) {
                cursor_ok = 0;
            }
            if (r.occurrence_count > 1) {
                cursor_ok = 0;
            }
            if (collected + r.occurrence_count <= one_count && paged != NULL) {
                summarise(&r, paged + collected, one_count - collected);
            }
            collected += r.occurrence_count;
            if (r.has_more) {
                if (r.complete != 0 || r.next_cursor == NULL) {
                    cursor_ok = 0;
                }
                free(cursor);
                cursor = r.next_cursor;
                r.next_cursor = NULL;
            } else {
                if (r.complete != 1 || r.next_cursor != NULL) {
                    cursor_ok = 0;
                }
                free(cursor);
                cursor = NULL;
                holo_comp_traverse_result_clear(&r);
                break;
            }
            holo_comp_traverse_result_clear(&r);
        }
        check("paged deep-000: every page valid, cursor chain terminates",
              cursor_ok && cursor == NULL && pages == 121);
        check("paged deep-000: 121 occurrences collected", collected == 121);
        if (paged != NULL) {
            for (i = 0; i < one_count; i++) {
                if (strcmp(paged[i].node_key, one[i].node_key) != 0 ||
                    strcmp(paged[i].note, one[i].note) != 0 ||
                    strcmp(paged[i].selected_sha, one[i].selected_sha) != 0 ||
                    paged[i].depth != one[i].depth ||
                    paged[i].order != one[i].order ||
                    paged[i].kind != one[i].kind ||
                    paged[i].dup != one[i].dup ||
                    paged[i].visit != one[i].visit ||
                    paged[i].outcome != one[i].outcome ||
                    paged[i].error != one[i].error) {
                    printf("DETAIL paged mismatch at %zu\n", i);
                    compare_ok = 0;
                    break;
                }
            }
        } else {
            compare_ok = 0;
        }
        check("paged deep-000: concatenation equals one-shot traversal",
              compare_ok);
        free(paged);
    }

    /* --- page_nodes=7 on doc-A equals one-shot --- */
    {
        OccSummary one_doc[8];
        OccSummary paged_doc[8];
        size_t got = 0;
        char *cursor = NULL;
        int ok = 1;
        memset(&r, 0, sizeof(r));
        req = mkreq("doc-A", 200, 0, 0, 0, 0, NULL);
        e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
        summarise(&r, one_doc, 8);
        holo_comp_traverse_result_clear(&r);
        for (;;) {
            HoloCompTraverseRequest pr =
                mkreq("doc-A", 200, 0, 0, 7, 0, cursor);
            memset(&r, 0, sizeof(r));
            e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
            if (e != HOLO_COMP_OK || got + r.occurrence_count > 8) {
                ok = 0;
                holo_comp_traverse_result_clear(&r);
                break;
            }
            summarise(&r, paged_doc + got, 8 - got);
            got += r.occurrence_count;
            if (r.has_more) {
                free(cursor);
                cursor = r.next_cursor;
                r.next_cursor = NULL;
                holo_comp_traverse_result_clear(&r);
            } else {
                holo_comp_traverse_result_clear(&r);
                free(cursor);
                cursor = NULL;
                break;
            }
        }
        for (i = 0; i < 8 && ok; i++) {
            if (strcmp(one_doc[i].node_key, paged_doc[i].node_key) != 0 ||
                strcmp(one_doc[i].note, paged_doc[i].note) != 0 ||
                strcmp(one_doc[i].selected_sha, paged_doc[i].selected_sha) !=
                    0 ||
                one_doc[i].depth != paged_doc[i].depth ||
                one_doc[i].dup != paged_doc[i].dup ||
                one_doc[i].kind != paged_doc[i].kind ||
                one_doc[i].order != paged_doc[i].order) {
                ok = 0;
            }
        }
        check("paged doc-A (page_nodes=7): equals one-shot", ok && got == 8);
    }

    /* --- diamond DAG: shared subtree expanded once, both paths kept --- */
    {
        static const int want_depth[7] = {0, 1, 2, 3, 4, 1, 2};
        static const int want_dup[7] = {0, 0, 0, 0, 0, 0, 1};
        int table_ok = 1;
        memset(&r, 0, sizeof(r));
        req = mkreq("diamond-root", 64, 0, 0, 0, 0, NULL);
        e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
        check("diamond: ok complete", e == HOLO_COMP_OK &&
              r.outcome == HOLO_COMP_OUTCOME_OK && r.complete == 1 &&
              r.occurrence_count == 7 && r.visits == 7);
        check("diamond: duplicate reach = d-shared",
              r.duplicate_reach_count == 1 &&
                  str_eq(r.duplicate_reaches[0], "d-shared"));
        check("diamond: order/depths/duplicate flag",
              r.occurrences[0].comp_id[0] != '\0' &&
                  str_eq(r.occurrences[0].comp_id, "diamond-root") &&
                  str_eq(r.occurrences[1].comp_id, "d-left") &&
                  str_eq(r.occurrences[2].comp_id, "d-shared") &&
                  str_eq(r.occurrences[3].comp_id, "d-leaf") &&
                  str_eq(r.occurrences[4].object, "p07r02") &&
                  str_eq(r.occurrences[5].comp_id, "d-right") &&
                  str_eq(r.occurrences[6].comp_id, "d-shared"));
        check("diamond: duplicate d-shared occurrence keeps right-branch note",
              r.occurrences[6].duplicate == 1 &&
                  note_is(&r.occurrences[6], "right->shared") &&
                  r.occurrences[2].duplicate == 0 &&
                  note_is(&r.occurrences[2], "left->shared"));
        for (i = 0; i < 7; i++) {
            if (r.occurrences[i].depth != want_depth[i] ||
                r.occurrences[i].duplicate != want_dup[i]) {
                table_ok = 0;
            }
        }
        check("diamond: depth/dup table", table_ok);
        holo_comp_traverse_result_clear(&r);
    }
    free(one);
}

/* ------------------------------------------------------------------------- */
/* Traverse: cycles, unknown targets, rejected items                          */
/* ------------------------------------------------------------------------- */
static void test_traverse_cycles_errors(HoloCompositionStore *store,
                                        HoloObjRefRegistry *offline) {
    HoloCompTraverseRequest req;
    HoloCompTraverseResult r;
    HoloCompError e;

    /* Self-cycle. */
    memset(&r, 0, sizeof(r));
    req = mkreq("cyc-self", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("cyc-self: rejected REFERENCE_CYCLE",
          e == HOLO_COMP_ERR_REFERENCE_CYCLE &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.error == HOLO_COMP_ERR_REFERENCE_CYCLE &&
              str_eq(r.error_name, "REFERENCE_CYCLE") &&
              r.cycle_found == 1 &&
              r.complete == 0 && r.has_more == 0 &&
              r.next_cursor == NULL);
    check_str("cyc-self: cycle path", r.cycle_path, "cyc-self > cyc-self");
    check("cyc-self: start + back-edge occurrence (2)",
          r.occurrence_count == 2 &&
              r.occurrences[0].kind == HOLO_COMP_NODE_COMPOSITION &&
              r.occurrences[0].outcome == HOLO_COMP_OUTCOME_OK &&
              r.occurrences[1].cycle_back_edge == 1 &&
              r.occurrences[1].depth == 1 && r.occurrences[1].order == 1 &&
              str_eq(r.occurrences[1].comp_id, "cyc-self") &&
              r.occurrences[1].outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.occurrences[1].error == HOLO_COMP_ERR_REFERENCE_CYCLE &&
              note_is(&r.occurrences[1], "自环") &&
              str_eq(r.occurrences[1].path, "cyc-self > cyc-self"));
    holo_comp_traverse_result_clear(&r);

    /* Mutual cycle a -> b -> a. */
    memset(&r, 0, sizeof(r));
    req = mkreq("cyc-a", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("cyc-a: rejected REFERENCE_CYCLE, path a > b > a",
          e == HOLO_COMP_ERR_REFERENCE_CYCLE && r.cycle_found == 1 &&
              str_eq(r.cycle_path, "cyc-a > cyc-b > cyc-a") &&
              r.occurrence_count == 3 &&
              r.occurrences[2].cycle_back_edge == 1 &&
              r.occurrences[2].depth == 2 &&
              str_eq(r.occurrences[2].comp_id, "cyc-a"));
    check("cyc-a: not reported as duplicate reach", r.duplicate_reach_count == 0);
    holo_comp_traverse_result_clear(&r);

    /* 3-cycle. */
    memset(&r, 0, sizeof(r));
    req = mkreq("cyc-0", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("cyc-0: 3-cycle rejected, path 0 > 1 > 2 > 0",
          e == HOLO_COMP_ERR_REFERENCE_CYCLE && r.cycle_found == 1 &&
              str_eq(r.cycle_path, "cyc-0 > cyc-1 > cyc-2 > cyc-0") &&
              r.occurrence_count == 4 &&
              r.occurrences[3].depth == 3 &&
              str_eq(r.occurrences[3].comp_id, "cyc-0"));
    holo_comp_traverse_result_clear(&r);

    /* Back-edge through a reference item's inline child to an ancestor
     * composition: cyc-ref -> node-p07r02#ocr-text -> cyc-ref. */
    memset(&r, 0, sizeof(r));
    req = mkreq("cyc-ref", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("cyc-ref: ref child back-edge rejected, path via node-p07r02",
          e == HOLO_COMP_ERR_REFERENCE_CYCLE && r.cycle_found == 1 &&
              str_eq(r.cycle_path,
                     "cyc-ref > repo-src/node-p07r02#ocr-text > cyc-ref") &&
              r.occurrence_count == 3 &&
              r.occurrences[1].kind == HOLO_COMP_NODE_REF &&
              str_eq(r.occurrences[1].object, "node-p07r02") &&
              selected_is(&r.occurrences[1], p07r02_text) &&
              r.occurrences[1].outcome == HOLO_COMP_OUTCOME_OK &&
              r.occurrences[2].cycle_back_edge == 1 &&
              r.occurrences[2].depth == 2 &&
              str_eq(r.occurrences[2].comp_id, "cyc-ref") &&
              note_is(&r.occurrences[2], "回到 cyc-ref"));
    holo_comp_traverse_result_clear(&r);

    /* A cycle reached only after page boundaries still terminates with
     * REFERENCE_CYCLE and never yields a continuation cursor. */
    {
        char *cursor = NULL;
        int page = 0;
        int ok_pages = 1;
        memset(&r, 0, sizeof(r));
        req = mkreq("cyc-0", 64, 0, 0, 1, 0, NULL);
        e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
        check("paged cyc-0: start page exposes a cursor",
              e == HOLO_COMP_OK && r.has_more == 1 && r.next_cursor != NULL &&
                  r.occurrence_count == 1);
        cursor = r.next_cursor;
        r.next_cursor = NULL;
        holo_comp_traverse_result_clear(&r);
        while (page < 10) {
            HoloCompTraverseRequest pr =
                mkreq("cyc-0", 64, 0, 0, 1, 0, cursor);
            page++;
            memset(&r, 0, sizeof(r));
            e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
            free(cursor);
            cursor = NULL;
            if (e == HOLO_COMP_ERR_REFERENCE_CYCLE) {
                ok_pages = ok_pages &&
                           r.cycle_found == 1 && r.has_more == 0 &&
                           r.next_cursor == NULL &&
                           r.occurrence_count == 1 &&
                           r.occurrences[0].cycle_back_edge == 1 &&
                           str_eq(r.cycle_path,
                                  "cyc-0 > cyc-1 > cyc-2 > cyc-0");
                holo_comp_traverse_result_clear(&r);
                break;
            }
            if (e != HOLO_COMP_OK || !r.has_more || r.next_cursor == NULL) {
                ok_pages = 0;
                holo_comp_traverse_result_clear(&r);
                break;
            }
            cursor = r.next_cursor;
            r.next_cursor = NULL;
            holo_comp_traverse_result_clear(&r);
        }
        free(cursor);
        if (!(ok_pages && page == 3)) {
            printf("DETAIL paged cyc-0: ok_pages=%d page=%d\n", ok_pages,
                   page);
        }
        check("paged cyc-0: cycle reported on 4th call, no cursor after error",
              ok_pages && page == 3);
    }

    /* Mixed-repo composition traverses as one ordered graph. */
    memset(&r, 0, sizeof(r));
    req = mkreq("cross-repo", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("traverse cross-repo: 4 occurrences, ok, no duplicate, no cycle",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_OK &&
              r.complete == 1 && r.occurrence_count == 4 &&
              r.duplicate_reach_count == 0 && r.cycle_found == 0 &&
              str_eq(r.occurrences[1].repo, "repo-other") &&
              str_eq(r.occurrences[2].repo, "repo-src") &&
              str_eq(r.occurrences[3].repo, "repo-album") &&
              selected_is(&r.occurrences[2], p03r02_text) &&
              selected_is(&r.occurrences[3], note_text));
    holo_comp_traverse_result_clear(&r);

    /* Unknown object target: A02 OBJECT_NOT_FOUND -> traverse REFERENCE_UNKNOWN. */
    memset(&r, 0, sizeof(r));
    req = mkreq("bad-ref", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("bad-ref: traverse maps unknown target to REFERENCE_UNKNOWN",
          e == HOLO_COMP_ERR_REFERENCE_UNKNOWN &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.error == HOLO_COMP_ERR_REFERENCE_UNKNOWN &&
              str_eq(r.error_name, "REFERENCE_UNKNOWN") &&
              r.complete == 0 && r.has_more == 0 &&
              r.next_cursor == NULL && r.occurrence_count == 2 &&
              r.occurrences[1].outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.occurrences[1].error == HOLO_COMP_ERR_OBJECT_NOT_FOUND &&
              str_eq(r.occurrences[1].error_name, "OBJECT_NOT_FOUND") &&
              r.occurrences[1].selected == NULL &&
              note_is(&r.occurrences[1], "unknown object"));
    check("bad-ref: error detail keeps the concrete A02 cause",
          strstr(r.error_detail, "OBJECT_NOT_FOUND") != NULL);
    holo_comp_traverse_result_clear(&r);

    /* Unknown child composition: REFERENCE_UNKNOWN before entering it. */
    memset(&r, 0, sizeof(r));
    req = mkreq("bad-comp", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("bad-comp: unknown child composition -> REFERENCE_UNKNOWN",
          e == HOLO_COMP_ERR_REFERENCE_UNKNOWN &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.occurrence_count == 1 &&
              r.occurrences[0].kind == HOLO_COMP_NODE_COMPOSITION &&
              strstr(r.error_detail, "no-such-comp") != NULL);
    holo_comp_traverse_result_clear(&r);

    /* Undeclared dependency: rejected item, structural pass completes. */
    memset(&r, 0, sizeof(r));
    req = mkreq("dep-unknown-comp", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("traverse dep-unknown: DEPENDENCY_UNKNOWN, complete with item kept",
          e == HOLO_COMP_ERR_DEPENDENCY_UNKNOWN &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.error == HOLO_COMP_ERR_DEPENDENCY_UNKNOWN &&
              r.complete == 1 && r.has_more == 0 && r.visits == 2 &&
              r.occurrence_count == 2 &&
              r.occurrences[1].outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.occurrences[1].error ==
                  HOLO_COMP_ERR_DEPENDENCY_UNKNOWN &&
              r.occurrences[1].dep_count == 1 &&
              r.occurrences[1].deps[0].error ==
                  HOLO_COMP_ERR_DEPENDENCY_UNKNOWN);
    holo_comp_traverse_result_clear(&r);

    /* Pinned digest mismatch: rejected item, traversal completes. */
    memset(&r, 0, sizeof(r));
    req = mkreq("pinned-bad", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("traverse pinned-bad: DIGEST_MISMATCH item, complete",
          e == HOLO_COMP_ERR_DIGEST_MISMATCH &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.complete == 1 && r.occurrence_count == 2 &&
              r.occurrences[1].pinned_matches == 0 &&
              r.occurrences[1].error == HOLO_COMP_ERR_DIGEST_MISMATCH &&
              r.occurrences[1].selected != NULL &&
              str_eq(r.occurrences[1].selected_sha256, SHA_P07R02));
    holo_comp_traverse_result_clear(&r);

    memset(&r, 0, sizeof(r));
    req = mkreq("bad-pin-dep", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("traverse bad-pin-dep: dependency DIGEST_MISMATCH rejected",
          e == HOLO_COMP_ERR_DIGEST_MISMATCH &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.complete == 1 && r.occurrence_count == 2 &&
              r.occurrences[1].outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.occurrences[1].deps[0].error ==
                  HOLO_COMP_ERR_DIGEST_MISMATCH);
    holo_comp_traverse_result_clear(&r);
}

/* ------------------------------------------------------------------------- */
/* Budgets and cursor continuation                                            */
/* ------------------------------------------------------------------------- */
static void test_budgets_cursor(HoloCompositionStore *store,
                                HoloObjRefRegistry *offline) {
    HoloCompTraverseRequest req;
    HoloCompTraverseResult r;
    HoloCompError e;
    char *cursor = NULL;

    /* --- max_depth / max_nodes hard caps on one-item --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 0, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("one-item max_depth=0: DEPTH_BUDGET_EXCEEDED (budget kind depth)",
          e == HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
              r.error == HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED &&
              r.budget_kind == 1 && r.complete == 0 && r.has_more == 0 &&
              r.next_cursor == NULL && r.occurrence_count == 1 &&
              r.visits == 1 &&
              strstr(r.error_detail, "max_depth=0") != NULL);
    holo_comp_traverse_result_clear(&r);

    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 10, 1, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("one-item max_nodes=0: DEPTH_BUDGET_EXCEEDED at start, 0 occurrences",
          e == HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED && r.budget_kind == 2 &&
              r.occurrence_count == 0 && r.visits == 0 &&
              strstr(r.error_detail, "max_nodes=0") != NULL);
    holo_comp_traverse_result_clear(&r);

    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 10, 1, 1, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("one-item max_nodes=1: DEPTH_BUDGET_EXCEEDED at child, 1 occurrence",
          e == HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED && r.budget_kind == 2 &&
              r.occurrence_count == 1 && r.visits == 1);
    holo_comp_traverse_result_clear(&r);

    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 1, 1, 2, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("one-item max_nodes=2, max_depth=1: ok complete",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_OK &&
              r.complete == 1 && r.occurrence_count == 2 && r.visits == 2);
    holo_comp_traverse_result_clear(&r);

    /* --- empty composition --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("empty-comp", 0, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("empty-comp max_depth=0: ok complete (start only)",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_OK &&
              r.complete == 1 && r.occurrence_count == 1 &&
              r.occurrences[0].kind == HOLO_COMP_NODE_COMPOSITION);
    holo_comp_traverse_result_clear(&r);

    memset(&r, 0, sizeof(r));
    req = mkreq("empty-comp", 64, 1, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("empty-comp max_nodes=0: budget error, 0 occurrences",
          e == HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED &&
              r.occurrence_count == 0);
    holo_comp_traverse_result_clear(&r);

    /* --- page_nodes=0 means unlimited (a single call completes) --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("page_nodes=0 means unlimited: complete in one call",
          e == HOLO_COMP_OK && r.complete == 1 && r.has_more == 0 &&
              r.occurrence_count == 2 && r.visits == 2 &&
              r.next_cursor == NULL);
    holo_comp_traverse_result_clear(&r);

    /* --- page_nodes=1: start emitted, then the item, then complete --- */
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 64, 0, 0, 1, 0, NULL);
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("page_nodes=1 page1: start emitted, more remain",
              e == HOLO_COMP_OK && r.complete == 0 && r.has_more == 1 &&
                  r.occurrence_count == 1 && r.visits == 1 &&
                  r.occurrences[0].kind == HOLO_COMP_NODE_COMPOSITION &&
                  r.next_cursor != NULL);
        cursor = r.next_cursor;
        r.next_cursor = NULL;
        holo_comp_traverse_result_clear(&r);
    }
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 64, 0, 0, 1, 0, cursor);
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("page_nodes=1 page2: item emitted, complete",
              e == HOLO_COMP_OK && r.complete == 1 && r.has_more == 0 &&
                  r.next_cursor == NULL && r.occurrence_count == 1 &&
                  r.visits == 2 &&
                  str_eq(r.occurrences[0].object, "p07r02") &&
                  selected_is(&r.occurrences[0], p07r02_text));
        free(cursor);
        cursor = NULL;
        holo_comp_traverse_result_clear(&r);
    }

    /* --- page_bytes: content-sized page budget --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 64, 0, 0, 0, 29, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("page_bytes=29: start emitted, 30-byte item deferred",
          e == HOLO_COMP_OK && r.complete == 0 && r.has_more == 1 &&
              r.occurrence_count == 1 &&
              r.occurrences[0].kind == HOLO_COMP_NODE_COMPOSITION &&
              r.next_cursor != NULL);
    cursor = r.next_cursor;
    r.next_cursor = NULL;
    holo_comp_traverse_result_clear(&r);
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 64, 0, 0, 0, 29, cursor);
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("page_bytes=29 resume: budget too small, no progress",
              e == HOLO_COMP_OK && r.complete == 0 && r.has_more == 1 &&
                  r.occurrence_count == 0 && r.next_cursor != NULL);
        free(cursor);
        cursor = r.next_cursor;
        r.next_cursor = NULL;
        holo_comp_traverse_result_clear(&r);
    }
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 64, 0, 0, 0, 30, cursor);
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("page_bytes=30 resume: 30-byte item fits exactly, complete",
              e == HOLO_COMP_OK && r.complete == 1 && r.has_more == 0 &&
                  r.occurrence_count == 1 && r.visits == 2 &&
                  selected_is(&r.occurrences[0], p07r02_text));
        free(cursor);
        cursor = NULL;
        holo_comp_traverse_result_clear(&r);
    }
    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 64, 0, 0, 0, 1, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("page_bytes=1: only zero-byte start emitted, has_more",
          e == HOLO_COMP_OK && r.complete == 0 && r.has_more == 1 &&
              r.occurrence_count == 1 && r.next_cursor != NULL);
    holo_comp_traverse_result_clear(&r);

    /* --- cursor validation --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 64, 0, 0, 1, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("cursor for validation: page1 pending",
          e == HOLO_COMP_OK && r.has_more == 1 && r.next_cursor != NULL);
    cursor = r.next_cursor;
    r.next_cursor = NULL;
    holo_comp_traverse_result_clear(&r);
    {
        HoloCompTraverseRequest pr =
            mkreq("empty-comp", 64, 0, 0, 1, 0, cursor);
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("cursor mismatched start -> CURSOR_INVALID",
              e == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
                  r.error == HOLO_COMP_ERR_CURSOR_INVALID);
        holo_comp_traverse_result_clear(&r);
    }
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 65, 0, 0, 1, 0, cursor);
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("cursor mismatched max_depth -> CURSOR_INVALID",
              e == HOLO_COMP_ERR_CURSOR_INVALID);
        holo_comp_traverse_result_clear(&r);
    }
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 64, 1, 5, 1, 0, cursor);
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("cursor mismatched max_nodes -> CURSOR_INVALID",
              e == HOLO_COMP_ERR_CURSOR_INVALID);
        holo_comp_traverse_result_clear(&r);
    }
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 64, 0, 0, 1, 0, "HCUR1|g=1|");
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("truncated cursor -> CURSOR_INVALID",
              e == HOLO_COMP_ERR_CURSOR_INVALID);
        holo_comp_traverse_result_clear(&r);
    }
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 64, 0, 0, 1, 0, "HCUR9|g=1|");
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("unknown cursor version -> CURSOR_INVALID",
              e == HOLO_COMP_ERR_CURSOR_INVALID);
        holo_comp_traverse_result_clear(&r);
    }
    /* Store generation changes on put: old cursor must be rejected. */
    {
        HoloCompError pe;
        char err[256];
        pe = holo_comp_put_composition(
            store,
            "{\"id\":\"cursor-extra\",\"repo\":\"repo-album\","
            "\"snapshot\":\"snap-0001\",\"items\":[]}",
            err, sizeof(err));
        check("put cursor-extra (generation change)", pe == HOLO_COMP_OK);
        {
            HoloCompTraverseRequest pr =
                mkreq("one-item", 64, 0, 0, 1, 0, cursor);
            memset(&r, 0, sizeof(r));
            e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
            check("cursor from older store generation -> CURSOR_INVALID",
                  e == HOLO_COMP_ERR_CURSOR_INVALID &&
                      strstr(r.error_detail, "generation") != NULL);
            holo_comp_traverse_result_clear(&r);
        }
    }
    free(cursor);
    cursor = NULL;

    /* --- max_nodes is cumulative across pages --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 64, 1, 2, 1, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("cumulative max_nodes=2 page1: start, visits=1, more",
          e == HOLO_COMP_OK && r.has_more == 1 && r.visits == 1 &&
              r.occurrence_count == 1 && r.next_cursor != NULL);
    cursor = r.next_cursor;
    r.next_cursor = NULL;
    holo_comp_traverse_result_clear(&r);
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 64, 1, 2, 1, 0, cursor);
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("cumulative max_nodes=2 page2: child fits, complete",
              e == HOLO_COMP_OK && r.complete == 1 && r.visits == 2 &&
                  r.occurrence_count == 1 && r.next_cursor == NULL);
        free(cursor);
        cursor = NULL;
        holo_comp_traverse_result_clear(&r);
    }
    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", 64, 1, 1, 1, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("cumulative max_nodes=1 page1: start, visits=1, more",
          e == HOLO_COMP_OK && r.has_more == 1 && r.visits == 1 &&
              r.occurrence_count == 1 && r.next_cursor != NULL);
    cursor = r.next_cursor;
    r.next_cursor = NULL;
    holo_comp_traverse_result_clear(&r);
    {
        HoloCompTraverseRequest pr =
            mkreq("one-item", 64, 1, 1, 1, 0, cursor);
        memset(&r, 0, sizeof(r));
        e = holo_comp_traverse(store, offline, &pr, &r, NULL, 0);
        check("cumulative max_nodes=1 page2: child exceeds -> budget error",
              e == HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED &&
                  r.budget_kind == 2 && r.occurrence_count == 0 &&
                  r.visits == 1 && r.complete == 0 && r.has_more == 0);
        free(cursor);
        cursor = NULL;
        holo_comp_traverse_result_clear(&r);
    }

    /* --- huge budgets --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("doc-A", 1000000, 1, 1000000, 1000000, 1000000, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("huge budgets on doc-A: ok complete 8",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_OK &&
              r.complete == 1 && r.occurrence_count == 8);
    holo_comp_traverse_result_clear(&r);

    /* --- invalid arguments and default request --- */
    memset(&r, 0, sizeof(r));
    req = mkreq("one-item", -1, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("negative max_depth -> INVALID_ARGUMENT",
          e == HOLO_COMP_ERR_INVALID_ARGUMENT &&
              r.outcome == HOLO_COMP_OUTCOME_REJECTED);
    holo_comp_traverse_result_clear(&r);
    memset(&r, 0, sizeof(r));
    req = mkreq("no-such", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &req, &r, NULL, 0);
    check("unknown start composition -> COMPOSITION_NOT_FOUND",
          e == HOLO_COMP_ERR_COMPOSITION_NOT_FOUND);
    holo_comp_traverse_result_clear(&r);
    {
        HoloCompTraverseRequest def;
        holo_comp_traverse_request_default(&def);
        check("request default: max_depth=64, no node budget, unlimited page",
              def.max_depth == 64 && def.has_max_nodes == 0 &&
                  def.max_nodes == 0 && def.page_nodes == 0 &&
                  def.page_bytes == 0 && def.cursor == NULL &&
                  def.start == NULL);
    }
}

/* ------------------------------------------------------------------------- */
/* Provenance trace (P27: cycles marked, never blocking)                      */
/* ------------------------------------------------------------------------- */
static void ref_buf(char *out, size_t cap, const char *repo, const char *object,
                    const char *snapshot, const char *role) {
    snprintf(out, cap,
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"%s\","
             "\"object\":\"%s\",\"version\":{\"kind\":\"snapshot\",\"id\":"
             "\"%s\"},\"facet\":{\"role\":\"%s\"}}",
             repo, object, snapshot, role);
}

static void test_provenance(HoloCompositionStore *store,
                            HoloObjRefRegistry *offline) {
    HoloCompProvenanceResult r;
    HoloCompError e;
    char ref[512];
    char err[256];

    /* p07r01 <-> p03r02 see_also cycle. */
    ref_buf(ref, sizeof(ref), "repo-src", "p07r01", "snap-0003", "ocr-text");
    memset(&r, 0, sizeof(r));
    e = holo_comp_provenance_trace(store, offline, ref, &r, err, sizeof(err));
    check("provenance p07r01: ok, cycle marked, not blocked, readable",
          e == HOLO_COMP_OK && r.outcome == HOLO_COMP_OUTCOME_OK &&
              r.provenance_cycle == 1 && r.blocked == 0 && r.readable == 1);
    check_str("provenance p07r01: cycle path", r.cycle_path,
              "repo-src/p07r01 > repo-src/p03r02 > repo-src/p07r01");
    check("provenance p07r01: cycle edges sorted (0001, 0002)",
          r.cycle_edge_count == 2 &&
              str_eq(r.cycle_edges[0], "prov-cycle-0001") &&
              str_eq(r.cycle_edges[1], "prov-cycle-0002"));
    check("provenance p07r01: cycle contains both objects",
          r.cycle_contains_count == 2 &&
              str_eq(r.cycle_contains[0], "repo-src/p03r02") &&
              str_eq(r.cycle_contains[1], "repo-src/p07r01"));
    check("provenance p07r01: 2 edges examined, both marked cycle",
          r.edge_count == 2 && r.edges[0].cycle_edge == 1 &&
              r.edges[1].cycle_edge == 1 &&
              r.unknown_target_count == 0 &&
              r.visited_count == 2);
    holo_comp_provenance_result_clear(&r);

    /* Start at p03r02: the other direction of the cycle. */
    ref_buf(ref, sizeof(ref), "repo-src", "p03r02", "snap-0003", "ocr-text");
    memset(&r, 0, sizeof(r));
    e = holo_comp_provenance_trace(store, offline, ref, &r, err, sizeof(err));
    check("provenance p03r02: cycle path reversed",
          e == HOLO_COMP_OK && r.provenance_cycle == 1 &&
              str_eq(r.cycle_path,
                     "repo-src/p03r02 > repo-src/p07r01 > repo-src/p03r02") &&
              r.blocked == 0 && r.readable == 1);
    holo_comp_provenance_result_clear(&r);

    /* Promoted node: A02 promoted_from edge + the see_also cycle. */
    ref_buf(ref, sizeof(ref), "repo-src", "node-p07r01", "snap-0003",
            "ocr-text");
    memset(&r, 0, sizeof(r));
    e = holo_comp_provenance_trace(store, offline, ref, &r, err, sizeof(err));
    check("provenance node-p07r01: promoted_from included, cycle still marked",
          e == HOLO_COMP_OK && r.readable == 1 && r.provenance_cycle == 1 &&
              r.blocked == 0 && r.edge_count == 3 &&
              r.visited_count == 3);
    check("provenance node-p07r01: promoted edge is fixed (repo/object/sha)",
          str_eq(r.edges[0].edge_id, "promoted_from#0") &&
              str_eq(r.edges[0].kind, "promoted_from") &&
              str_eq(r.edges[0].from_object, "node-p07r01") &&
              str_eq(r.edges[0].to_object, "p07r01") &&
              str_eq(r.edges[0].to_snapshot, "snap-0003") &&
              str_eq(r.edges[0].to_sha256, SHA_TEXT) &&
              r.edges[0].cycle_edge == 0);
    check("provenance node-p07r01: cycle edges are the see_also pair",
          r.cycle_edge_count == 2 &&
              str_eq(r.cycle_edges[0], "prov-cycle-0001") &&
              str_eq(r.cycle_edges[1], "prov-cycle-0002") &&
              r.edges[1].cycle_edge == 1 && r.edges[2].cycle_edge == 1);
    holo_comp_provenance_result_clear(&r);

    /* Unknown provenance target: recorded, not followed, not blocking. */
    ref_buf(ref, sizeof(ref), "repo-src", "p07r02", "snap-0003", "ocr-text");
    memset(&r, 0, sizeof(r));
    e = holo_comp_provenance_trace(store, offline, ref, &r, err, sizeof(err));
    check("provenance p07r02: unknown target recorded, no cycle, not blocked",
          e == HOLO_COMP_OK && r.provenance_cycle == 0 && r.blocked == 0 &&
              r.readable == 1 && r.edge_count == 1 &&
              r.unknown_target_count == 1 &&
              str_eq(r.unknown_targets[0], "repo-src/ghost-1") &&
              r.edges[0].unknown_target == 1);
    holo_comp_provenance_result_clear(&r);

    /* Unknown start object: trace still succeeds, readable=0. */
    ref_buf(ref, sizeof(ref), "repo-src", "ghost-1", "snap-0003", "ocr-text");
    memset(&r, 0, sizeof(r));
    e = holo_comp_provenance_trace(store, offline, ref, &r, err, sizeof(err));
    check("provenance ghost start: ok, readable=0, no edges",
          e == HOLO_COMP_OK && r.readable == 0 && r.edge_count == 0 &&
              r.provenance_cycle == 0 && r.blocked == 0);
    holo_comp_provenance_result_clear(&r);

    /* External offline start: not readable, provenance still not blocked. */
    ref_buf(ref, sizeof(ref), "repo-ext", "e01r01", "snap-0001", "ocr-text");
    memset(&r, 0, sizeof(r));
    e = holo_comp_provenance_trace(store, offline, ref, &r, err, sizeof(err));
    check("provenance external offline start: readable=0, blocked=0, ok",
          e == HOLO_COMP_OK && r.readable == 0 && r.blocked == 0 &&
              r.provenance_cycle == 0 && r.edge_count == 0);
    holo_comp_provenance_result_clear(&r);

    /* Mutable start target is rejected (provenance must not follow CURRENT). */
    {
        const char *mutable_ref =
            "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
            "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
            "\"id\":\"CURRENT\"},\"facet\":{\"role\":\"ocr-text\"}}";
        memset(&r, 0, sizeof(r));
        e = holo_comp_provenance_trace(store, offline, mutable_ref, &r, err,
                                       sizeof(err));
        check("provenance start with CURRENT -> PROVENANCE_FOLLOW_FORBIDDEN",
              e == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN &&
                  r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
                  r.error == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN);
        holo_comp_provenance_result_clear(&r);
    }
    /* Malformed / identity-less start refs. */
    memset(&r, 0, sizeof(r));
    e = holo_comp_provenance_trace(store, offline, "{", &r, err, sizeof(err));
    check("provenance malformed start -> REF_FORMAT_INVALID",
          e == HOLO_COMP_ERR_REF_FORMAT_INVALID);
    holo_comp_provenance_result_clear(&r);
    memset(&r, 0, sizeof(r));
    e = holo_comp_provenance_trace(
        store, offline, "{\"format\":\"holo.object-ref.v1\"}", &r, err,
        sizeof(err));
    check("provenance identity-less start -> PROVENANCE_TARGET_UNKNOWN",
          e == HOLO_COMP_ERR_PROVENANCE_TARGET_UNKNOWN);
    holo_comp_provenance_result_clear(&r);

    /* F5: only snapshot/generation version kinds are accepted on the start
     * ref; other kinds error with 14 (previously OK/readable=0 for cursor /
     * volume and 53 for current/latest/fallback). */
    {
        const char *bad_kinds[] = {"FALLBACK", "Fallback", "*", "current",
                                   "latest", "cursor", "volume"};
        size_t bk;
        for (bk = 0; bk < sizeof(bad_kinds) / sizeof(bad_kinds[0]); bk++) {
            char sref[512];
            char label[256];
            snprintf(sref, sizeof(sref),
                     "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                     "\"object\":\"p07r01\",\"version\":{\"kind\":\"%s\"}}",
                     bad_kinds[bk]);
            memset(&r, 0, sizeof(r));
            e = holo_comp_provenance_trace(store, offline, sref, &r, err,
                                           sizeof(err));
            snprintf(label, sizeof(label),
                     "provenance start kind '%s' -> VERSION_KIND_FORBIDDEN",
                     bad_kinds[bk]);
            check(label, e == HOLO_COMP_ERR_VERSION_KIND_FORBIDDEN &&
                              r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
                              r.error ==
                                  HOLO_COMP_ERR_VERSION_KIND_FORBIDDEN);
            holo_comp_provenance_result_clear(&r);
        }
    }
    {
        const char *bad_ids[] = {"CURRENT", "FALLBACK", "Fallback", "latest",
                                 "*"};
        size_t bi;
        for (bi = 0; bi < sizeof(bad_ids) / sizeof(bad_ids[0]); bi++) {
            char sref[512];
            char label[256];
            snprintf(sref, sizeof(sref),
                     "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                     "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
                     "\"id\":\"%s\"}}",
                     bad_ids[bi]);
            memset(&r, 0, sizeof(r));
            e = holo_comp_provenance_trace(store, offline, sref, &r, err,
                                           sizeof(err));
            snprintf(label, sizeof(label),
                     "provenance start snapshot id '%s' -> "
                     "PROVENANCE_FOLLOW_FORBIDDEN",
                     bad_ids[bi]);
            check(label,
                  e == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN &&
                      r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
                      r.error == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN);
            holo_comp_provenance_result_clear(&r);
        }
    }
    {
        const char *sref =
            "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
            "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
            "\"unit\":\"unit-docs\",\"generation\":\"fallback\"}}";
        memset(&r, 0, sizeof(r));
        e = holo_comp_provenance_trace(store, offline, sref, &r, err,
                                       sizeof(err));
        check("provenance start mutable generation -> "
              "PROVENANCE_FOLLOW_FORBIDDEN",
              e == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN &&
                  r.error == HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN);
        holo_comp_provenance_result_clear(&r);
    }
    /* Other malformed starts surface the matching reference code (not
     * OK/readable=0): missing version, invalid repo, unknown field. */
    {
        const char *sref =
            "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
            "\"object\":\"p07r01\"}";
        memset(&r, 0, sizeof(r));
        e = holo_comp_provenance_trace(store, offline, sref, &r, err,
                                       sizeof(err));
        check("provenance start without version -> REF_FIELD_REQUIRED",
              e == HOLO_COMP_ERR_REF_FIELD_REQUIRED &&
                  r.error == HOLO_COMP_ERR_REF_FIELD_REQUIRED);
        holo_comp_provenance_result_clear(&r);
    }
    {
        const char *sref =
            "{\"format\":\"holo.object-ref.v1\",\"repo\":\"REPO_BAD\","
            "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
            "\"id\":\"snap-0003\"}}";
        memset(&r, 0, sizeof(r));
        e = holo_comp_provenance_trace(store, offline, sref, &r, err,
                                       sizeof(err));
        check("provenance start invalid repo -> REPO_ID_INVALID",
              e == HOLO_COMP_ERR_REPO_ID_INVALID &&
                  r.outcome == HOLO_COMP_OUTCOME_REJECTED);
        holo_comp_provenance_result_clear(&r);
    }
    {
        const char *sref =
            "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
            "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
            "\"id\":\"snap-0003\"},\"zzzz_unknown_ref_field\":1}";
        memset(&r, 0, sizeof(r));
        e = holo_comp_provenance_trace(store, offline, sref, &r, err,
                                       sizeof(err));
        check("provenance start with unknown field -> REF_FIELD_UNKNOWN",
              e == HOLO_COMP_ERR_REF_FIELD_UNKNOWN &&
                  r.error == HOLO_COMP_ERR_REF_FIELD_UNKNOWN);
        holo_comp_provenance_result_clear(&r);
    }
    /* A syntactically valid start whose repo is merely unknown is still a
     * completed trace with readable=0 (not an error). */
    {
        const char *sref =
            "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-ghost\","
            "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
            "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"}}";
        memset(&r, 0, sizeof(r));
        e = holo_comp_provenance_trace(store, offline, sref, &r, err,
                                       sizeof(err));
        check("provenance unknown repo start: ok, readable=0, not blocked",
              e == HOLO_COMP_OK && r.readable == 0 && r.blocked == 0 &&
                  r.edge_count == 0);
        holo_comp_provenance_result_clear(&r);
    }
}

/* ------------------------------------------------------------------------- */
/* No automatic triggers / no side effects (K1 §8.2)                         */
/* ------------------------------------------------------------------------- */
static void test_no_auto_side_effects(HoloCompositionStore *store,
                                      HoloObjRefRegistry *offline) {
    char reg_manifest[640];
    char store_manifest[640];
    char tmp_path[640];
    char reg_before[65], reg_after[65];
    char blob_before[65], blob_after[65];
    char store_before[65], store_after[65];
    char compos_before[65], compos_after[65];
    HoloObjRefStats s1, s2;
    HoloCompComposeResult cr;
    HoloCompTraverseResult tr;
    HoloCompProvenanceResult pr;
    HoloCompTraverseRequest req;
    char ref[512];
    char err[256];

    snprintf(reg_manifest, sizeof(reg_manifest), "%s/registry/registry.json",
             g_root);
    snprintf(tmp_path, sizeof(tmp_path), "%s/registry/compositions.json",
             g_root);
    snprintf(store_manifest, sizeof(store_manifest),
             "%s/main-store/compositions.json", g_root);
    file_sha(reg_manifest, reg_before);
    snprintf(tmp_path, sizeof(tmp_path), "%s/registry/blobs.chunk", g_root);
    file_sha(tmp_path, blob_before);
    snprintf(tmp_path, sizeof(tmp_path), "%s/registry/FORMAT", g_root);
    file_sha(tmp_path, compos_before);
    file_sha(store_manifest, store_before);
    memset(&s1, 0, sizeof(s1));
    check("no-auto: stats before",
          holo_objref_stats(offline, &s1) == HOLO_OBJREF_OK);

    memset(&cr, 0, sizeof(cr));
    holo_comp_compose(store, offline, "album-01", &cr, NULL, 0);
    holo_comp_compose_result_clear(&cr);
    memset(&tr, 0, sizeof(tr));
    req = mkreq("album-01", 64, 0, 0, 0, 0, NULL);
    holo_comp_traverse(store, offline, &req, &tr, NULL, 0);
    holo_comp_traverse_result_clear(&tr);
    ref_buf(ref, sizeof(ref), "repo-src", "node-p07r01", "snap-0003",
            "ocr-text");
    memset(&pr, 0, sizeof(pr));
    holo_comp_provenance_trace(store, offline, ref, &pr, err, sizeof(err));
    holo_comp_provenance_result_clear(&pr);

    file_sha(reg_manifest, reg_after);
    snprintf(tmp_path, sizeof(tmp_path), "%s/registry/blobs.chunk", g_root);
    file_sha(tmp_path, blob_after);
    snprintf(tmp_path, sizeof(tmp_path), "%s/registry/FORMAT", g_root);
    file_sha(tmp_path, compos_after);
    file_sha(store_manifest, store_after);
    memset(&s2, 0, sizeof(s2));
    check("no-auto: stats after",
          holo_objref_stats(offline, &s2) == HOLO_OBJREF_OK);
    check("no-auto: registry manifest/blob/FORMAT unchanged",
          str_eq(reg_before, reg_after) && str_eq(blob_before, blob_after) &&
              str_eq(compos_before, compos_after));
    check("no-auto: composition store manifest unchanged by reads",
          str_eq(store_before, store_after));
    check("no-auto: registry counters unchanged (no registration, no index, "
          "no plugin)",
          memcmp(&s1, &s2, sizeof(s1)) == 0);
    snprintf(tmp_path, sizeof(tmp_path), "%s/main-store/%s", g_root,
             HOLO_COMP_MANIFEST_TMP);
    check("no-auto: no temp manifest left behind", !path_exists(tmp_path));
    /* Forbidden trigger/orchestration fields are rejected at load/put
     * (covered in test_store_lifecycle); this run only reads. */
}

/* ------------------------------------------------------------------------- */
/* Attempt-2 regressions: cursor integrity / cross-open, error details,       */
/* provenance codes, promoted digest                                          */
/* ------------------------------------------------------------------------- */
static char *xstrdup_test(const char *s) {
    size_t n = strlen(s);
    char *out = (char *)malloc(n + 1);
    if (out != NULL) {
        memcpy(out, s, n + 1);
    }
    return out;
}

/* Replaces the value of cursor field `|name=<value>|`. */
static char *cursor_tamper_field(const char *cursor, const char *field,
                                 const char *value) {
    char pat[64];
    const char *p;
    const char *end;
    size_t pre, vlen, tail;
    char *out;
    snprintf(pat, sizeof(pat), "|%s=", field);
    p = strstr(cursor, pat);
    if (p == NULL) {
        return NULL;
    }
    p += strlen(pat);
    end = strchr(p, '|');
    if (end == NULL) {
        end = p + strlen(p);
    }
    pre = (size_t)(p - cursor);
    vlen = strlen(value);
    tail = strlen(end);
    out = (char *)malloc(pre + vlen + tail + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, cursor, pre);
    memcpy(out + pre, value, vlen);
    memcpy(out + pre + vlen, end, tail + 1);
    return out;
}

/* Replaces one numeric flag (0=is_comp, 1=emitted, 2=dup, 3=next_child) of
 * the `frame`-th stack frame (0-based) in the cursor. */
static char *cursor_tamper_frame_flag_at(const char *cursor, int frame,
                                         int field_index, const char *value) {
    const char *k = strstr(cursor, "|k=");
    const char *p;
    int frame_no = 0;
    if (k == NULL || frame < 0) {
        return NULL;
    }
    p = k + 3;
    for (;;) {
        const char *frame_end = p;
        const char *q;
        int commas = 0;
        if (*p == '\0' || *p == '|') {
            return NULL;
        }
        while (*frame_end != '\0' && *frame_end != ';' &&
               *frame_end != '|') {
            frame_end++;
        }
        if (frame_no == frame) {
            q = p;
            while (q < frame_end) {
                if (*q == ',') {
                    commas++;
                    if (commas == field_index + 1) {
                        const char *val_start = q + 1;
                        const char *val_end = val_start;
                        size_t pre, vlen, tail;
                        char *out;
                        while (val_end < frame_end && *val_end != ',') {
                            val_end++;
                        }
                        pre = (size_t)(val_start - cursor);
                        vlen = strlen(value);
                        tail = strlen(val_end);
                        out = (char *)malloc(pre + vlen + tail + 1);
                        if (out == NULL) {
                            return NULL;
                        }
                        memcpy(out, cursor, pre);
                        memcpy(out + pre, value, vlen);
                        memcpy(out + pre + vlen, val_end, tail + 1);
                        return out;
                    }
                }
                q++;
            }
            return NULL;
        }
        if (*frame_end != ';') {
            return NULL;
        }
        frame_no++;
        p = frame_end + 1;
    }
}

/* Replaces one numeric flag of the first stack frame in the cursor. */
static char *cursor_tamper_frame_flag(const char *cursor, int field_index,
                                      const char *value) {
    return cursor_tamper_frame_flag_at(cursor, 0, field_index, value);
}

/* Flips the first hex digit after `marker` (e.g. "|e=" or "|m="). */
static char *cursor_flip_after(const char *cursor, const char *marker) {
    const char *p = strstr(cursor, marker);
    char *out;
    if (p == NULL) {
        return NULL;
    }
    p += strlen(marker);
    while (*p != '\0' &&
           !((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) {
        p++;
    }
    if (*p == '\0') {
        return NULL;
    }
    out = xstrdup_test(cursor);
    if (out == NULL) {
        return NULL;
    }
    out[p - cursor] = (*p == '0') ? '1' : '0';
    return out;
}

static char *cursor_flip_middle(const char *cursor) {
    size_t len = strlen(cursor);
    size_t i;
    char *out = xstrdup_test(cursor);
    if (out == NULL) {
        return NULL;
    }
    for (i = len / 2; i < len; i++) {
        char c = out[i];
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
            out[i] = (c == '0') ? '1' : '0';
            return out;
        }
    }
    free(out);
    return NULL;
}

static char *cursor_flip_last(const char *cursor) {
    size_t len = strlen(cursor);
    char *out = xstrdup_test(cursor);
    if (out == NULL || len == 0) {
        free(out);
        return NULL;
    }
    out[len - 1] = (out[len - 1] == '0') ? '1' : '0';
    return out;
}

static char *cursor_truncate_to(const char *cursor, size_t drop) {
    size_t len = strlen(cursor);
    char *out;
    if (drop >= len) {
        return NULL;
    }
    out = (char *)malloc(len - drop + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, cursor, len - drop);
    out[len - drop] = '\0';
    return out;
}

static char *cursor_append(const char *cursor, const char *suffix) {
    size_t len = strlen(cursor);
    size_t slen = strlen(suffix);
    char *out = (char *)malloc(len + slen + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, cursor, len);
    memcpy(out + len, suffix, slen + 1);
    return out;
}

/* ------------------------------------------------------------------------- */
/* HCUR3 test-side HMAC-SHA256 and attack builders (independent of the module) */
/* ------------------------------------------------------------------------- */
#define TEST_CURSOR_DOMAIN "holo.composition.cursor.v3\n"

static int test_hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

static void test_hex_str(char *out, size_t cap, const char *s) {
    static const char digits[] = "0123456789abcdef";
    size_t i, n = strlen(s);
    if (n * 2 + 1 > cap) {
        if (cap > 0) {
            out[0] = '\0';
        }
        return;
    }
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        out[i * 2] = digits[c >> 4];
        out[i * 2 + 1] = digits[c & 0x0F];
    }
    out[n * 2] = '\0';
}

/* Reads <store_dir>/cursor.key (64 lowercase hex + optional LF) into 32 bytes. */
static int test_read_cursor_key(const char *store_dir, unsigned char key[32]) {
    char path[1024];
    char *data = NULL;
    size_t len = 0;
    size_t i;
    snprintf(path, sizeof(path), "%s/cursor.key", store_dir);
    if (read_whole(path, &data, &len) != 0) {
        return -1;
    }
    while (len > 0 && (data[len - 1] == '\n' || data[len - 1] == '\r')) {
        len--;
    }
    if (len != 64) {
        free(data);
        return -1;
    }
    for (i = 0; i < 32; i++) {
        int hi = test_hex_nibble(data[i * 2]);
        int lo = test_hex_nibble(data[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            free(data);
            return -1;
        }
        key[i] = (unsigned char)((hi << 4) | lo);
    }
    free(data);
    return 0;
}

/* HMAC-SHA256(key, "holo.composition.cursor.v3\n" || cursor[0..plen)). */
static void test_cursor_hmac(const unsigned char key[32], const char *cursor,
                             size_t plen, char out[65]) {
    unsigned char ipad[64], opad[64], inner[32], raw[32];
    HoloSha256 ctx;
    size_t i;
    for (i = 0; i < 64; i++) {
        unsigned char kb = i < 32 ? key[i] : 0;
        ipad[i] = (unsigned char)(kb ^ 0x36);
        opad[i] = (unsigned char)(kb ^ 0x5c);
    }
    holo_sha256_init(&ctx);
    holo_sha256_update(&ctx, ipad, sizeof(ipad));
    holo_sha256_update(&ctx, TEST_CURSOR_DOMAIN,
                       strlen(TEST_CURSOR_DOMAIN));
    holo_sha256_update(&ctx, cursor, plen);
    holo_sha256_final(&ctx, inner);
    holo_sha256_init(&ctx);
    holo_sha256_update(&ctx, opad, sizeof(opad));
    holo_sha256_update(&ctx, inner, sizeof(inner));
    holo_sha256_final(&ctx, raw);
    holo_sha256_hex_digest(raw, out);
}

/* Replaces the "|h=<64hex>" tag with an HMAC computed with `key` over the
 * unchanged payload. */
static char *cursor_retag_with_key(const char *cursor,
                                   const unsigned char key[32]) {
    const char *last = strrchr(cursor, '|');
    char tag[65];
    char *out;
    size_t plen;
    if (last == NULL || strncmp(last, "|h=", 3) != 0) {
        return NULL;
    }
    plen = (size_t)(last - cursor);
    test_cursor_hmac(key, cursor, plen, tag);
    out = (char *)malloc(plen + 3 + 64 + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, cursor, plen);
    memcpy(out + plen, "|h=", 3);
    memcpy(out + plen + 3, tag, 64);
    out[plen + 67] = '\0';
    return out;
}

/* Simulates an attacker with no cursor.key who guesses the tag is a public
 * SHA-256 over the domain prefix and payload, and recomputes it. */
static char *cursor_public_sha_resign(const char *cursor) {
    const char *last = strrchr(cursor, '|');
    char digest[65];
    char *out;
    size_t plen;
    HoloSha256 ctx;
    uint8_t raw[32];
    if (last == NULL || strncmp(last, "|h=", 3) != 0) {
        return NULL;
    }
    plen = (size_t)(last - cursor);
    holo_sha256_init(&ctx);
    holo_sha256_update(&ctx, TEST_CURSOR_DOMAIN, strlen(TEST_CURSOR_DOMAIN));
    holo_sha256_update(&ctx, cursor, plen);
    holo_sha256_final(&ctx, raw);
    holo_sha256_hex_digest(raw, digest);
    out = (char *)malloc(plen + 3 + 64 + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, cursor, plen);
    memcpy(out + plen, "|h=", 3);
    memcpy(out + plen + 3, digest, 64);
    out[plen + 67] = '\0';
    return out;
}

/* Computes the tag with a wrong key (attacker does not know cursor.key). */
static char *cursor_wrong_key_resign(const char *cursor) {
    unsigned char wrong[32];
    size_t i;
    for (i = 0; i < 32; i++) {
        wrong[i] = (unsigned char)(0x5a + i * 7);
    }
    return cursor_retag_with_key(cursor, wrong);
}

/* Builds a legacy HCUR2 token (prefix + old public checksum) with the same
 * payload; it must be rejected because only HCUR3 is accepted. */
static char *cursor_legacy_hcur2(const char *cursor) {
    static const char domain[] = "holo.composition.cursor.v2\n";
    const char *last = strrchr(cursor, '|');
    char *payload;
    char *out;
    size_t plen;
    HoloSha256 ctx;
    uint8_t raw[32];
    char digest[65];
    if (last == NULL || strncmp(last, "|h=", 3) != 0) {
        return NULL;
    }
    plen = (size_t)(last - cursor);
    payload = (char *)malloc(plen + 1);
    if (payload == NULL) {
        return NULL;
    }
    memcpy(payload, cursor, plen);
    payload[plen] = '\0';
    if (strncmp(payload, "HCUR3|", 6) != 0) {
        free(payload);
        return NULL;
    }
    memcpy(payload, "HCUR2|", 6);
    holo_sha256_init(&ctx);
    holo_sha256_update(&ctx, domain, strlen(domain));
    holo_sha256_update(&ctx, payload, plen);
    holo_sha256_final(&ctx, raw);
    holo_sha256_hex_digest(raw, digest);
    out = (char *)malloc(plen + 3 + 64 + 1);
    if (out == NULL) {
        free(payload);
        return NULL;
    }
    memcpy(out, payload, plen);
    memcpy(out + plen, "|c=", 3);
    memcpy(out + plen + 3, digest, 64);
    out[plen + 67] = '\0';
    free(payload);
    return out;
}

/* Inserts `insert` immediately before the final "|h=" tag. */
static char *cursor_insert_before_tag(const char *cursor, const char *insert) {
    const char *last = strrchr(cursor, '|');
    size_t plen, ilen, tlen;
    char *out;
    if (last == NULL || strncmp(last, "|h=", 3) != 0) {
        return NULL;
    }
    plen = (size_t)(last - cursor);
    ilen = strlen(insert);
    tlen = strlen(last);
    out = (char *)malloc(plen + ilen + tlen + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, cursor, plen);
    memcpy(out + plen, insert, ilen);
    memcpy(out + plen + ilen, last, tlen + 1);
    return out;
}

/* Appends a future node key to the cursor's expanded set (does not change v). */
static char *cursor_expanded_append(const char *cursor, const char *node_key) {
    const char *p = strstr(cursor, "|e=");
    const char *end;
    char hx[1100];
    char *val, *out;
    size_t vlen, hlen;
    if (p == NULL) {
        return NULL;
    }
    p += 3;
    end = strchr(p, '|');
    if (end == NULL) {
        return NULL;
    }
    test_hex_str(hx, sizeof(hx), node_key);
    vlen = (size_t)(end - p);
    hlen = strlen(hx);
    val = (char *)malloc(vlen + 1 + hlen + 1);
    if (val == NULL) {
        return NULL;
    }
    memcpy(val, p, vlen);
    val[vlen] = ';';
    memcpy(val + vlen + 1, hx, hlen + 1);
    out = cursor_tamper_field(cursor, "e", val);
    free(val);
    return out;
}

/* Drops the last stack frame from |k= (the cursor must have at least 2). */
static char *cursor_drop_last_frame(const char *cursor) {
    const char *k = strstr(cursor, "|k=");
    const char *end;
    const char *semi;
    char *out;
    size_t prefix_len, keep_len, tail_len;
    if (k == NULL) {
        return NULL;
    }
    k += 3;
    end = strchr(k, '|');
    if (end == NULL) {
        return NULL;
    }
    semi = end - 1;
    while (semi >= k && *semi != ';') {
        semi--;
    }
    if (semi < k) {
        return NULL; /* only one frame */
    }
    prefix_len = (size_t)(k - cursor);
    keep_len = (size_t)(semi - k);
    tail_len = strlen(end);
    out = (char *)malloc(prefix_len + keep_len + tail_len + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, cursor, prefix_len);
    memcpy(out + prefix_len, k, keep_len);
    memcpy(out + prefix_len + keep_len, end, tail_len + 1);
    return out;
}

static void expect_cursor_invalid_req(HoloCompositionStore *store,
                                      HoloObjRefRegistry *reg,
                                      const HoloCompTraverseRequest *q,
                                      const char *label) {
    char name[256];
    HoloCompTraverseResult r;
    HoloCompError e;
    memset(&r, 0, sizeof(r));
    e = holo_comp_traverse(store, reg, q, &r, NULL, 0);
    snprintf(name, sizeof(name), "cursor tamper: %s -> CURSOR_INVALID", label);
    check(name, e == HOLO_COMP_ERR_CURSOR_INVALID &&
                   r.outcome == HOLO_COMP_OUTCOME_REJECTED &&
                   r.error == HOLO_COMP_ERR_CURSOR_INVALID &&
                   r.complete == 0 && r.has_more == 0 &&
                   r.next_cursor == NULL && r.occurrence_count == 0);
    holo_comp_traverse_result_clear(&r);
}

static void expect_cursor_invalid(HoloCompositionStore *store,
                                  HoloObjRefRegistry *reg, const char *cursor,
                                  const char *label) {
    HoloCompTraverseRequest q = mkreq("doc-A", 64, 0, 0, 2, 0, cursor);
    expect_cursor_invalid_req(store, reg, &q, label);
}

static void expect_open_detail(const char *name, const char *format,
                               const char *manifest, HoloCompError want,
                               const char *want_substr) {
    char dir[768];
    char path[896];
    char err[512];
    HoloCompositionStore *store = NULL;
    HoloCompError e;
    snprintf(dir, sizeof(dir), "%s/corrupt-%s", g_root, name);
    mkdir_or_die(dir);
    snprintf(path, sizeof(path), "%s/FORMAT", dir);
    if (format != NULL) {
        write_whole(path, format, strlen(format));
    }
    snprintf(path, sizeof(path), "%s/compositions.json", dir);
    if (manifest != NULL) {
        write_whole(path, manifest, strlen(manifest));
    }
    err[0] = '\0';
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    if (e != want || store != NULL ||
        strstr(err, want_substr) == NULL) {
        printf("DETAIL open-detail %s: got %s [%s] want %s containing '%s'\n",
               name, holo_comp_error_name(e), err,
               holo_comp_error_name(want), want_substr);
    }
    check(name, e == want && store == NULL &&
                   strstr(err, want_substr) != NULL);
    if (store != NULL) {
        holo_comp_close(store);
    }
}

/* F3: error details must name the real offending field (no use-after-free). */
static void test_open_error_details(void) {
    const char *long_name =
        "zzzz_unknown_root_field_0123456789_abcdefghijklmnopqrstuvwxyz_"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789";
    const char *longer_name =
        "zzzz_unknown_root_field_0123456789_abcdefghijklmnopqrstuvwxyz_"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_"
        "another_long_suffix_0123456789_abcdefghijklmnopqrstuvwxyz_"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789";
    char manifest[1024];
    int i;

    for (i = 0; i < 3; i++) {
        char name[64];
        snprintf(name, sizeof(name), "detail-root-unknown-%d", i);
        expect_open_detail(
            name, "HOLOCOMP1\n",
            "{\"format\":\"holo.composition-store.v1\","
            "\"zzzz_unexpected_field_abcdefgh\":1}\n",
            HOLO_COMP_ERR_COMPOSITION_CORRUPT,
            "zzzz_unexpected_field_abcdefgh");
    }
    snprintf(manifest, sizeof(manifest),
             "{\"format\":\"holo.composition-store.v1\",\"%s\":[1,2]}\n",
             long_name);
    expect_open_detail("detail-root-unknown-long", "HOLOCOMP1\n", manifest,
                       HOLO_COMP_ERR_COMPOSITION_CORRUPT, long_name);
    snprintf(manifest, sizeof(manifest),
             "{\"format\":\"holo.composition-store.v1\",\"%s\":[1,2]}\n",
             longer_name);
    check("detail long unknown field is >127 chars", strlen(longer_name) > 127);
    expect_open_detail("detail-root-unknown-longer", "HOLOCOMP1\n", manifest,
                       HOLO_COMP_ERR_COMPOSITION_CORRUPT, longer_name);
    expect_open_detail(
        "detail-root-unknown-string", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\","
        "\"zzzz_unexpected_field_abcdefgh\":\"value\"}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT,
        "zzzz_unexpected_field_abcdefgh");

    expect_open_detail(
        "detail-item-unknown", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"compositions\":["
        "{\"id\":\"c\",\"repo\":\"r\",\"snapshot\":\"s\",\"items\":["
        "{\"order\":1,\"composition\":\"c\","
        "\"nested_zzzz_item_field\":1}]}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT, "nested_zzzz_item_field");
    expect_open_detail(
        "detail-dep-unknown", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"dependencies\":["
        "{\"dep_id\":\"d\",\"dep_nested_zzzz_field\":1}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT, "dep_nested_zzzz_field");
    expect_open_detail(
        "detail-edge-unknown", "HOLOCOMP1\n",
        "{\"format\":\"holo.composition-store.v1\",\"provenance_edges\":["
        "{\"id\":\"e\",\"edge_nested_zzzz_field\":1}]}\n",
        HOLO_COMP_ERR_COMPOSITION_CORRUPT, "edge_nested_zzzz_field");
}

/* F7: promoted_sha256 is the A02 promoted_from edge's fixed content digest,
 * not the selector-narrowed selected digest. */
static void test_promoted_selector(HoloObjRefRegistry *offline) {
    char dir[768];
    char err[256];
    HoloCompositionStore *store = NULL;
    HoloCompComposeResult cr;
    HoloCompTraverseResult tr;
    HoloCompTraverseRequest q;
    HoloCompError e;
    const char *comp =
        "{\"id\":\"promo-sel\",\"repo\":\"repo-album\",\"snapshot\":"
        "\"snap-0001\",\"title\":\"promoted selector\",\"items\":["
        "{\"order\":1,\"note\":\"promoted + selector\",\"ref\":{"
        "\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
        "\"object\":\"node-p07r01\",\"version\":{\"kind\":\"snapshot\","
        "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"},"
        "\"selector\":{\"kind\":\"utf8-bytes\",\"start\":561,"
        "\"end\":567}}}]}";

    snprintf(dir, sizeof(dir), "%s/promo-sel-store", g_root);
    mkdir_or_die(dir);
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("promo-sel: create store", e == HOLO_COMP_OK && store != NULL);
    if (store == NULL) {
        return;
    }
    e = holo_comp_put_composition(store, comp, err, sizeof(err));
    check("promo-sel: put composition with promoted node + selector",
          e == HOLO_COMP_OK);
    memset(&cr, 0, sizeof(cr));
    e = holo_comp_compose(store, offline, "promo-sel", &cr, err, sizeof(err));
    check("promo-sel: compose ok", e == HOLO_COMP_OK &&
                                      cr.outcome == HOLO_COMP_OUTCOME_OK &&
                                      cr.item_count == 1);
    if (cr.item_count == 1) {
        const HoloCompOccurrence *it = &cr.items[0];
        check("promo-sel: content digest is edge content digest (4e15...)",
              str_eq(it->content_sha256, SHA_TEXT));
        check("promo-sel: selected digest is selector digest (7bdf...)",
              str_eq(it->selected_sha256, SHA_JIANGYU) &&
                  it->selected != NULL && it->selected_len == 6 &&
                  memcmp(it->selected, "疆域", 6) == 0);
        check("promo-sel: promoted_from reported", it->has_promoted_from == 1 &&
                                                       str_eq(it->promoted_repo,
                                                              "repo-src") &&
                                                       str_eq(it->promoted_object,
                                                              "p07r01"));
        check("promo-sel: promoted_sha256 is the fixed edge digest (4e15...), "
              "not selected",
              str_eq(it->promoted_sha256, SHA_TEXT) &&
                  !str_eq(it->promoted_sha256, SHA_JIANGYU));
    }
    holo_comp_compose_result_clear(&cr);

    memset(&tr, 0, sizeof(tr));
    q = mkreq("promo-sel", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &q, &tr, err, sizeof(err));
    check("promo-sel: traverse ok with 2 occurrences",
          e == HOLO_COMP_OK && tr.complete == 1 && tr.occurrence_count == 2);
    if (tr.occurrence_count == 2) {
        const HoloCompOccurrence *o = &tr.occurrences[1];
        check("promo-sel: traversed occurrence has edge digest, selected "
              "digest and selected bytes",
              str_eq(o->promoted_sha256, SHA_TEXT) &&
                  str_eq(o->selected_sha256, SHA_JIANGYU) &&
                  o->selected != NULL && o->selected_len == 6 &&
                  memcmp(o->selected, "疆域", 6) == 0);
    }
    holo_comp_traverse_result_clear(&tr);
    holo_comp_close(store);
}

/* F1/F2: cursor integrity, per-field tamper, truncation/append, re-signed
 * invariants and different-store rejection. */
static void test_cursor_integrity(HoloCompositionStore *store,
                                  HoloObjRefRegistry *offline) {
    HoloCompTraverseRequest q;
    HoloCompTraverseResult r;
    HoloCompError e;
    char *base = NULL;
    char *t = NULL;
    unsigned char key[32];
    char main_dir[1024];
    char key_path[1024];
    char root_hx[1100];
    char pg7_hx[1100];
    char e_val[2300];

    memset(&r, 0, sizeof(r));
    q = mkreq("doc-A", 64, 0, 0, 2, 0, NULL);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("cursor-integrity: baseline page1 on doc-A",
          e == HOLO_COMP_OK && r.has_more == 1 && r.next_cursor != NULL);
    base = r.next_cursor;
    r.next_cursor = NULL;
    holo_comp_traverse_result_clear(&r);
    if (base == NULL) {
        return;
    }
    check("cursor-integrity: HCUR3 cursor carries HMAC tag and done=0",
          strncmp(base, "HCUR3|", 6) == 0 &&
              strstr(base, "|h=") != NULL &&
              strstr(base, "|done=0|") != NULL);
    snprintf(main_dir, sizeof(main_dir), "%s/main-store", g_root);
    snprintf(key_path, sizeof(key_path), "%s/cursor.key", main_dir);
    check("cursor-integrity: store has a cursor.key file",
          path_exists(key_path) && test_read_cursor_key(main_dir, key) == 0);
    {
        const char *tag = strrchr(base, '|');
        char want[65];
        char *retag;
        size_t plen = tag != NULL ? (size_t)(tag - base) : 0;
        test_cursor_hmac(key, base, plen, want);
        check("cursor-integrity: independent HMAC-SHA256 recomputation "
              "matches the tag",
              tag != NULL && str_eq(tag + 3, want));
        retag = cursor_retag_with_key(base, key);
        check("cursor-integrity: re-tagging the unchanged payload is "
              "idempotent",
              retag != NULL && str_eq(retag, base));
        free(retag);
    }
    test_hex_str(root_hx, sizeof(root_hx), "C:doc-A");
    test_hex_str(pg7_hx, sizeof(pg7_hx), "C:pg-7");

    /* The unmodified cursor still continues correctly. */
    memset(&r, 0, sizeof(r));
    q = mkreq("doc-A", 64, 0, 0, 2, 0, base);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("cursor-integrity: unmodified cursor resumes",
          e == HOLO_COMP_OK && r.occurrence_count == 2 &&
              r.has_more == 1 && r.next_cursor != NULL);
    holo_comp_traverse_result_clear(&r);

#define TAMPER(expr)                                                          \
    do {                                                                      \
        t = (expr);                                                           \
        if (t == NULL) {                                                      \
            check("cursor tamper: could not build variant", 0);               \
        } else {                                                              \
            expect_cursor_invalid(store, offline, t, #expr);                  \
            free(t);                                                          \
            t = NULL;                                                         \
        }                                                                     \
    } while (0)

    snprintf(e_val, sizeof(e_val), "%s;%s", root_hx, pg7_hx);
    {
        const char *zeros =
            "0000000000000000000000000000000000000000000000000000000000000000";
        /* Raw edits / tag corruption: every single one must fail the tag
         * check (or the old-format check) before any field is parsed. */
        TAMPER(cursor_tamper_field(base, "done", "1"));
        TAMPER(cursor_tamper_field(base, "v", "999"));
        TAMPER(cursor_tamper_field(base, "g", "99"));
        TAMPER(cursor_tamper_field(base, "hn", "1"));
        TAMPER(cursor_tamper_field(base, "n", "7"));
        TAMPER(cursor_tamper_field(base, "d", "65"));
        TAMPER(cursor_tamper_field(base, "s", "646f632d42")); /* "doc-B" */
        TAMPER(cursor_tamper_field(base, "e", "00"));
        TAMPER(cursor_tamper_field(base, "k", ""));
        TAMPER(cursor_tamper_field(base, "h", zeros));
        TAMPER(cursor_tamper_frame_flag(base, 0, "0")); /* is_comp */
        TAMPER(cursor_tamper_frame_flag(base, 1, "0")); /* emitted */
        TAMPER(cursor_tamper_frame_flag(base, 2, "1")); /* dup */
        TAMPER(cursor_tamper_frame_flag(base, 3, "9")); /* next_child */
        TAMPER(cursor_flip_middle(base));
        TAMPER(cursor_flip_after(base, "|e="));
        TAMPER(cursor_flip_after(base, "|m="));
        TAMPER(cursor_flip_after(base, "|i="));
        TAMPER(cursor_flip_last(base));
        TAMPER(cursor_truncate_to(base, 8));
        TAMPER(cursor_truncate_to(base, 67));
        TAMPER(cursor_append(base, "|x=1"));
        TAMPER(cursor_insert_before_tag(base, "|x=1"));
        /* Re-signing without the key: public SHA-256 guess, wrong key, old
         * HCUR2 checksum format. */
        TAMPER(cursor_public_sha_resign(base));
        TAMPER(cursor_wrong_key_resign(base));
        TAMPER(cursor_legacy_hcur2(base));
        /* R1b/R2b edits with no tag recomputation at all. */
        TAMPER(cursor_tamper_frame_flag_at(base, 1, 1, "0")); /* top emitted */
        TAMPER(cursor_tamper_frame_flag_at(base, 0, 3, "2")); /* root next */
        TAMPER(cursor_tamper_frame_flag_at(base, 0, 2, "1")); /* root dup */
        TAMPER(cursor_drop_last_frame(base));
        TAMPER(cursor_drop_last_frame(
            cursor_tamper_frame_flag_at(base, 0, 3, "2")));
        TAMPER(cursor_expanded_append(base, "C:pg-7"));
    }
#undef TAMPER

#define TAMPER_PUB(expr)                                                      \
    do {                                                                      \
        char *raw_ = (expr);                                                  \
        t = raw_ != NULL ? cursor_public_sha_resign(raw_) : NULL;             \
        free(raw_);                                                           \
        if (t == NULL) {                                                      \
            check("cursor public re-sign: could not build variant", 0);       \
        } else {                                                              \
            expect_cursor_invalid(store, offline, t,                          \
                                  "public-sha-resign: " #expr);               \
            free(t);                                                          \
            t = NULL;                                                         \
        }                                                                     \
    } while (0)

#define TAMPER_WRONG(expr)                                                    \
    do {                                                                      \
        char *raw_ = (expr);                                                  \
        t = raw_ != NULL ? cursor_wrong_key_resign(raw_) : NULL;              \
        free(raw_);                                                           \
        if (t == NULL) {                                                      \
            check("cursor wrong-key re-sign: could not build variant", 0);    \
        } else {                                                              \
            expect_cursor_invalid(store, offline, t,                          \
                                  "wrong-key-hmac: " #expr);                  \
            free(t);                                                          \
            t = NULL;                                                         \
        }                                                                     \
    } while (0)

#define TAMPER_KEY(expr)                                                      \
    do {                                                                      \
        char *raw_ = (expr);                                                  \
        t = raw_ != NULL ? cursor_retag_with_key(raw_, key) : NULL;           \
        free(raw_);                                                           \
        if (t == NULL) {                                                      \
            check("cursor key-holder re-sign: could not build variant", 0);   \
        } else {                                                              \
            expect_cursor_invalid(store, offline, t,                          \
                                  "key-holder-resign: " #expr);               \
            free(t);                                                          \
            t = NULL;                                                         \
        }                                                                     \
    } while (0)

    /* A caller without the key who recomputes a *public* SHA-256 tag (the
     * attempt-2 attack) must be rejected for every R1b/R2b edit class. */
    TAMPER_PUB(cursor_tamper_field(base, "done", "1"));
    TAMPER_PUB(cursor_tamper_field(base, "v", "999"));
    TAMPER_PUB(cursor_tamper_field(base, "v", "3"));
    TAMPER_PUB(cursor_tamper_frame_flag_at(base, 0, 3, "2"));
    TAMPER_PUB(cursor_tamper_frame_flag_at(base, 0, 3, "7"));
    TAMPER_PUB(cursor_tamper_frame_flag_at(base, 0, 2, "1"));
    TAMPER_PUB(cursor_tamper_frame_flag_at(base, 1, 3, "1"));
    TAMPER_PUB(cursor_tamper_frame_flag_at(base, 1, 2, "1"));
    TAMPER_PUB(cursor_tamper_frame_flag_at(base, 1, 1, "0"));
    TAMPER_PUB(cursor_drop_last_frame(base));
    TAMPER_PUB(cursor_drop_last_frame(
        cursor_tamper_frame_flag_at(base, 0, 3, "2")));
    TAMPER_PUB(
        cursor_tamper_field(cursor_expanded_append(base, "C:pg-7"), "v", "3"));
    TAMPER_PUB(cursor_expanded_append(base, "C:pg-7"));
    TAMPER_PUB(cursor_tamper_field(base, "e", root_hx));
    TAMPER_PUB(cursor_tamper_field(base, "e", e_val));
    TAMPER_PUB(cursor_tamper_field(base, "g", "99"));
    TAMPER_PUB(cursor_tamper_field(base, "s", "646f632d42"));
    TAMPER_PUB(cursor_flip_after(base, "|m="));
    TAMPER_PUB(cursor_flip_after(base, "|i="));
    TAMPER_PUB(cursor_tamper_field(base, "d", "65"));
    TAMPER_PUB(cursor_tamper_field(base, "n", "7"));
    TAMPER_PUB(cursor_tamper_field(base, "hn", "1"));
    TAMPER_PUB(cursor_insert_before_tag(base, "|x=1"));

    /* HMAC computed with a wrong key. */
    TAMPER_WRONG(cursor_tamper_field(base, "done", "1"));
    TAMPER_WRONG(cursor_tamper_field(base, "v", "999"));
    TAMPER_WRONG(cursor_tamper_frame_flag_at(base, 0, 3, "2"));
    TAMPER_WRONG(cursor_tamper_frame_flag_at(base, 0, 2, "1"));
    TAMPER_WRONG(cursor_drop_last_frame(base));
    TAMPER_WRONG(
        cursor_tamper_field(cursor_expanded_append(base, "C:pg-7"), "v", "3"));
    TAMPER_WRONG(cursor_tamper_frame_flag_at(base, 1, 1, "0"));

    /* A caller who holds cursor.key and re-signs an inconsistent state with a
     * valid tag must still be rejected by the DFS-prefix replay and the
     * store/request binding. */
    TAMPER_KEY(cursor_tamper_field(base, "done", "1"));
    TAMPER_KEY(cursor_tamper_field(base, "v", "999"));
    TAMPER_KEY(cursor_tamper_field(base, "v", "3"));
    TAMPER_KEY(cursor_tamper_field(base, "v", "1"));
    TAMPER_KEY(cursor_tamper_field(base, "g", "99"));
    TAMPER_KEY(cursor_tamper_field(base, "s", "646f632d42"));
    TAMPER_KEY(cursor_flip_after(base, "|m="));
    TAMPER_KEY(cursor_flip_after(base, "|i="));
    TAMPER_KEY(cursor_tamper_field(base, "d", "65"));
    TAMPER_KEY(cursor_tamper_field(base, "n", "7"));
    TAMPER_KEY(cursor_tamper_field(base, "hn", "1"));
    TAMPER_KEY(cursor_tamper_frame_flag_at(base, 0, 3, "2"));
    TAMPER_KEY(cursor_tamper_frame_flag_at(base, 0, 3, "7"));
    TAMPER_KEY(cursor_tamper_frame_flag_at(base, 0, 2, "1"));
    TAMPER_KEY(cursor_tamper_frame_flag_at(base, 1, 3, "1"));
    TAMPER_KEY(cursor_tamper_frame_flag_at(base, 1, 2, "1"));
    TAMPER_KEY(cursor_drop_last_frame(base));
    TAMPER_KEY(cursor_drop_last_frame(
        cursor_tamper_frame_flag_at(base, 0, 3, "2")));
    TAMPER_KEY(
        cursor_tamper_field(cursor_expanded_append(base, "C:pg-7"), "v", "3"));
    TAMPER_KEY(cursor_expanded_append(base, "C:pg-7"));
    TAMPER_KEY(cursor_tamper_field(base, "e", root_hx));
    TAMPER_KEY(cursor_tamper_field(base, "e", e_val));
    TAMPER_KEY(cursor_insert_before_tag(base, "|x=1"));
#undef TAMPER_PUB
#undef TAMPER_WRONG
#undef TAMPER_KEY

    /* Documented key-holder trust boundary (attempt-4 wording): with
     * cursor.key one can re-sign any genuinely reachable DFS prefix state.
     * Replaying the *earlier* page boundary before `pg-3` was emitted is
     * accepted and only re-emits the already delivered pg-3; this is not
     * possible without the key (all variants above are CURSOR_INVALID) and is
     * covered by the store-directory threat model.  This block covers only
     * the earlier-replay side.  Forward jumps (a real page-2/page-3 cursor, a
     * mid-page state or a near-completion state) are also accepted and DO
     * silently omit not-yet-delivered items while returning complete=1; they
     * are asserted as accepted-by-trust-model in test_cursor_forward_jump
     * below and described in composition.h. */
    {
        char *earlier = cursor_tamper_frame_flag_at(base, 1, 1, "0");
        char *retagged =
            earlier != NULL ? cursor_retag_with_key(earlier, key) : NULL;
        free(earlier);
        check("cursor key-holder replay: could build an earlier-state cursor",
              retagged != NULL);
        if (retagged != NULL) {
            memset(&r, 0, sizeof(r));
            q = mkreq("doc-A", 64, 0, 0, 2, 0, retagged);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            check("cursor key-holder replay: earlier reachable page state is "
                  "accepted (trust-model boundary; re-emits an already "
                  "delivered occurrence; forward jumps are covered by "
                  "test_cursor_forward_jump)",
                  e == HOLO_COMP_OK && r.occurrence_count == 2 &&
                      r.occurrences[0].kind == HOLO_COMP_NODE_COMPOSITION &&
                      str_eq(r.occurrences[0].comp_id, "pg-3"));
            holo_comp_traverse_result_clear(&r);
            free(retagged);
        }
    }

    /* F1: cursor from one store directory must not be accepted by another
     * store holding byte-identical manifest bytes at the same generation. */
    {
        char copy_dir[768];
        char src[896];
        char dst[896];
        char *data = NULL;
        size_t len = 0;
        HoloCompositionStore *copy = NULL;
        HoloCompositionStore *fresh = NULL;
        char *fc = NULL;
        char err[256];
        /* The live handle `store` has generation > 1 because earlier tests
         * put cursor-extra through it.  Open a fresh handle (generation 1)
         * and issue a cursor so the copy matches manifest *and* generation;
         * only the store directory (and key binding) can reject it. */
        e = holo_comp_open(main_dir, 0, &fresh, err, sizeof(err));
        check("cursor different store: open fresh main store",
              e == HOLO_COMP_OK && fresh != NULL);
        if (fresh != NULL) {
            memset(&r, 0, sizeof(r));
            q = mkreq("doc-A", 64, 0, 0, 2, 0, NULL);
            e = holo_comp_traverse(fresh, offline, &q, &r, NULL, 0);
            check("cursor different store: fresh generation-1 cursor",
                  e == HOLO_COMP_OK && r.next_cursor != NULL);
            fc = r.next_cursor;
            r.next_cursor = NULL;
            holo_comp_traverse_result_clear(&r);
            holo_comp_close(fresh);
        }
        snprintf(copy_dir, sizeof(copy_dir), "%s/main-store-copy", g_root);
        mkdir_or_die(copy_dir);
        snprintf(src, sizeof(src), "%s/main-store/FORMAT", g_root);
        snprintf(dst, sizeof(dst), "%s/FORMAT", copy_dir);
        check("cursor different store: read FORMAT", read_whole(src, &data, &len) == 0 &&
                                                         write_whole(dst, data, len) == 0);
        free(data);
        data = NULL;
        snprintf(src, sizeof(src), "%s/main-store/compositions.json", g_root);
        snprintf(dst, sizeof(dst), "%s/compositions.json", copy_dir);
        check("cursor different store: copy manifest",
              read_whole(src, &data, &len) == 0 &&
                  write_whole(dst, data, len) == 0);
        free(data);
        data = NULL;
        /* Copy the same key too: the HMAC then verifies and the rejection
         * must come from the store-directory binding, not from a missing or
         * different key. */
        snprintf(src, sizeof(src), "%s/main-store/cursor.key", g_root);
        snprintf(dst, sizeof(dst), "%s/cursor.key", copy_dir);
        check("cursor different store: copy cursor.key",
              read_whole(src, &data, &len) == 0 &&
                  write_whole(dst, data, len) == 0);
        free(data);
        e = holo_comp_open(copy_dir, 0, &copy, err, sizeof(err));
        check("cursor different store: open copy",
              e == HOLO_COMP_OK && copy != NULL);
        if (copy != NULL) {
            memset(&r, 0, sizeof(r));
            q = mkreq("doc-A", 64, 0, 0, 2, 0, fc);
            e = holo_comp_traverse(copy, offline, &q, &r, NULL, 0);
            check("cursor different store: rejected as CURSOR_INVALID "
                  "(same key, different directory)",
                  e == HOLO_COMP_ERR_CURSOR_INVALID &&
                      r.error == HOLO_COMP_ERR_CURSOR_INVALID &&
                      r.complete == 0 && r.has_more == 0 &&
                      r.next_cursor == NULL &&
                      strstr(r.error_detail, "directory") != NULL);
            holo_comp_traverse_result_clear(&r);
            holo_comp_close(copy);
        }
        free(fc);
    }

    /* R2c observation (recorded in attempt-4): an empty-string cursor is
     * treated like NULL, i.e. as "no cursor" / a fresh full traversal. */
    {
        memset(&r, 0, sizeof(r));
        q = mkreq("doc-A", 64, 0, 0, 0, 0, "");
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("cursor empty string: treated as no cursor (fresh full "
              "traversal, 8 of 8 occurrences)",
              e == HOLO_COMP_OK && r.complete == 1 &&
                  r.has_more == 0 && r.occurrence_count == 8);
        holo_comp_traverse_result_clear(&r);
    }
    free(base);
}

/* Returns 1 when an occurrence with `node_key` is present in the result. */
static int occ_has_key(const HoloCompTraverseResult *r, const char *node_key) {
    size_t i;
    for (i = 0; i < r->occurrence_count; i++) {
        if (str_eq(r->occurrences[i].node_key, node_key)) {
            return 1;
        }
    }
    return 0;
}

/*
 * Attempt-4: key-holder forward jump - ACCEPTED BY THE TRUST MODEL.
 *
 * The threat model in composition.h says a caller holding <store>/cursor.key
 * (or able to read the store directory) is fully trusted.  The DFS-prefix
 * invariants reject internally inconsistent cursors even for such a caller,
 * but they cannot tell whether a reachable prefix is EARLIER or LATER than
 * what the client has already received: an HCUR3 cursor is stateless.
 *
 * These tests assert the current, documented behaviour.  A key holder can
 * re-sign a real later page boundary (the doc-A page-2 / page-3 cursors, the
 * deep-000 prefix-6 cursor) or a genuinely reachable near-completion state
 * (album-01 after all 7 items) and hand it to a client that only received
 * page 1.  The store accepts it, returns the remaining suffix with
 * complete=1, and the client ends up with FEWER occurrences than a full
 * traversal (silent omission).  They are NOT rejection expectations; the
 * same payload re-signed without the key is rejected and is checked for
 * contrast.  A05 must enforce its own session/page-order state; see
 * "Cursor threat model" in composition.h.
 */
static void test_cursor_forward_jump(HoloObjRefRegistry *offline) {
    char main_dir[1024];
    char key_path[1040];
    unsigned char key[32];
    HoloCompositionStore *store = NULL;
    HoloCompTraverseRequest q;
    HoloCompTraverseResult r;
    HoloCompError e;
    char err[256];
    int ok;

    snprintf(main_dir, sizeof(main_dir), "%s/main-store", g_root);
    snprintf(key_path, sizeof(key_path), "%s/cursor.key", main_dir);
    ok = path_exists(key_path) && test_read_cursor_key(main_dir, key) == 0;
    check("forward-jump: store cursor.key is readable (key-holder precondition)",
          ok);
    if (!ok) {
        return;
    }
    err[0] = '\0';
    e = holo_comp_open(main_dir, 0, &store, err, sizeof(err));
    check("forward-jump: open main store for the key-holder attack",
          e == HOLO_COMP_OK && store != NULL);
    if (store == NULL) {
        return;
    }

    /* ---- 1. doc-A: real page-2 / page-3 cursors (8 occurrences total) ---- */
    {
        char *p1 = NULL, *p2 = NULL, *p3 = NULL;
        char *forged2 = NULL, *forged3 = NULL, *public2 = NULL;
        char skip2a[HOLO_COMP_MAX_KEY], skip2b[HOLO_COMP_MAX_KEY];
        char skip3a[HOLO_COMP_MAX_KEY], skip3b[HOLO_COMP_MAX_KEY];
        int accepted = 0, omitted = 0;
        skip2a[0] = skip2b[0] = skip3a[0] = skip3b[0] = '\0';

        memset(&r, 0, sizeof(r));
        q = mkreq("doc-A", 64, 0, 0, 2, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("forward-jump doc-A: client page 1 issued (2 of 8 occurrences)",
              e == HOLO_COMP_OK && r.occurrence_count == 2 &&
                  r.has_more == 1 && r.next_cursor != NULL);
        p1 = r.next_cursor;
        r.next_cursor = NULL;
        holo_comp_traverse_result_clear(&r);
        if (p1 != NULL) {
            /* Page on legitimately: this is the real page-2 cursor.  The
             * client never receives it; a key holder does. */
            memset(&r, 0, sizeof(r));
            q = mkreq("doc-A", 64, 0, 0, 2, 0, p1);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            check("forward-jump doc-A: store issues the real page-2 cursor",
                  e == HOLO_COMP_OK && r.occurrence_count == 2 &&
                      r.has_more == 1 && r.next_cursor != NULL);
            if (r.occurrence_count == 2 && r.next_cursor != NULL) {
                snprintf(skip2a, sizeof(skip2a), "%s",
                         r.occurrences[0].node_key);
                snprintf(skip2b, sizeof(skip2b), "%s",
                         r.occurrences[1].node_key);
                p2 = r.next_cursor;
                r.next_cursor = NULL;
            }
            holo_comp_traverse_result_clear(&r);
        }
        if (p2 != NULL) {
            memset(&r, 0, sizeof(r));
            q = mkreq("doc-A", 64, 0, 0, 2, 0, p2);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            check("forward-jump doc-A: store issues the real page-3 cursor",
                  e == HOLO_COMP_OK && r.occurrence_count == 2 &&
                      r.has_more == 1 && r.next_cursor != NULL);
            if (r.occurrence_count == 2 && r.next_cursor != NULL) {
                snprintf(skip3a, sizeof(skip3a), "%s",
                         r.occurrences[0].node_key);
                snprintf(skip3b, sizeof(skip3b), "%s",
                         r.occurrences[1].node_key);
                p3 = r.next_cursor;
                r.next_cursor = NULL;
            }
            holo_comp_traverse_result_clear(&r);
        }
        /* Key holder re-signs the real later cursors with cursor.key.  The
         * payload is unchanged, so re-tagging reproduces the genuine tokens. */
        if (p2 != NULL) {
            forged2 = cursor_retag_with_key(p2, key);
        }
        if (p3 != NULL) {
            forged3 = cursor_retag_with_key(p3, key);
        }
        check("forward-jump doc-A: cursor.key re-signs the real later cursors",
              forged2 != NULL && p2 != NULL && str_eq(forged2, p2) &&
                  forged3 != NULL && p3 != NULL && str_eq(forged3, p3));

        if (forged2 != NULL) {
            /* Client has only page 1 (2 occurrences); give it the page-2
             * cursor and let it finish with a larger page budget. */
            memset(&r, 0, sizeof(r));
            q = mkreq("doc-A", 64, 0, 0, 64, 0, forged2);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            accepted = e == HOLO_COMP_OK &&
                       r.outcome == HOLO_COMP_OUTCOME_OK && r.complete == 1 &&
                       r.has_more == 0 && r.next_cursor == NULL &&
                       r.occurrence_count == 4;
            /* The first undelivered page-2 occurrence (region image) never
             * appears.  The second one (the page image) also shows up later
             * as a *duplicate* reach with the same node key, so its key alone
             * cannot prove omission; the 2+4=6 count does. */
            omitted = 2 + r.occurrence_count == 6 && 6 < 8 &&
                      skip2a[0] != '\0' && !occ_has_key(&r, skip2a);
            holo_comp_traverse_result_clear(&r);
        }
        check("forward-jump doc-A: later real page-2 cursor is ACCEPTED and "
              "finishes with complete=1 (trust model)",
              accepted);
        check("forward-jump doc-A: page-2 forward jump silently omits the 2 "
              "undelivered page-2 occurrences (client has 2+4=6 of 8, "
              "complete=1)",
              omitted);

        /* Contrast: without cursor.key the same real page-2 payload is
         * rejected (public-SHA guess or another key). */
        if (p2 != NULL) {
            public2 = cursor_public_sha_resign(p2);
        }
        check("forward-jump doc-A: could build a no-key public-SHA re-sign "
              "of the later page-2 cursor",
              public2 != NULL);
        if (public2 != NULL) {
            expect_cursor_invalid(store, offline, public2,
                                  "forward-jump doc-A: public-SHA re-sign of "
                                  "the later page-2 cursor");
            free(public2);
        }

        if (forged3 != NULL) {
            memset(&r, 0, sizeof(r));
            q = mkreq("doc-A", 64, 0, 0, 64, 0, forged3);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            accepted = e == HOLO_COMP_OK &&
                       r.outcome == HOLO_COMP_OUTCOME_OK && r.complete == 1 &&
                       r.has_more == 0 && r.next_cursor == NULL &&
                       r.occurrence_count == 2;
            omitted = 2 + r.occurrence_count == 4 && 4 < 8 &&
                      skip3a[0] != '\0' && skip3b[0] != '\0' &&
                      !occ_has_key(&r, skip2a) && !occ_has_key(&r, skip2b) &&
                      !occ_has_key(&r, skip3a) && !occ_has_key(&r, skip3b);
            holo_comp_traverse_result_clear(&r);
        }
        check("forward-jump doc-A: later real page-3 cursor is ACCEPTED and "
              "finishes with complete=1 (trust model)",
              accepted);
        check("forward-jump doc-A: page-3 forward jump silently omits 4 of 8 "
              "occurrences (client has 2+2=4, complete=1)",
              omitted);

        free(p1);
        free(p2);
        free(p3);
        free(forged2);
        free(forged3);
    }

    /* ---- 2. deep-000: real prefix-6 cursor (121 occurrences total) ---- */
    {
        char *d1 = NULL, *d2 = NULL, *forged = NULL;
        char skip[3][HOLO_COMP_MAX_KEY];
        int i, accepted = 0, omitted = 0;
        for (i = 0; i < 3; i++) {
            skip[i][0] = '\0';
        }
        memset(&r, 0, sizeof(r));
        q = mkreq("deep-000", 200, 1, 1000, 3, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("forward-jump deep-000: client page 1 issued (3 of 121 "
              "occurrences)",
              e == HOLO_COMP_OK && r.occurrence_count == 3 &&
                  r.has_more == 1 && r.next_cursor != NULL);
        d1 = r.next_cursor;
        r.next_cursor = NULL;
        holo_comp_traverse_result_clear(&r);
        if (d1 != NULL) {
            memset(&r, 0, sizeof(r));
            q = mkreq("deep-000", 200, 1, 1000, 3, 0, d1);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            check("forward-jump deep-000: store issues the real prefix-6 cursor "
                  "(deep-003..005)",
                  e == HOLO_COMP_OK && r.occurrence_count == 3 &&
                      r.has_more == 1 && r.next_cursor != NULL);
            if (r.occurrence_count == 3 && r.next_cursor != NULL) {
                for (i = 0; i < 3; i++) {
                    snprintf(skip[i], sizeof(skip[i]), "%s",
                             r.occurrences[i].node_key);
                }
                d2 = r.next_cursor;
                r.next_cursor = NULL;
            }
            holo_comp_traverse_result_clear(&r);
        }
        if (d2 != NULL) {
            forged = cursor_retag_with_key(d2, key);
        }
        check("forward-jump deep-000: cursor.key re-signs the real prefix-6 "
              "cursor (deep-003..005 skipped)",
              forged != NULL && d2 != NULL && str_eq(forged, d2));
        if (forged != NULL) {
            memset(&r, 0, sizeof(r));
            q = mkreq("deep-000", 200, 1, 1000, 200, 0, forged);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            accepted = e == HOLO_COMP_OK &&
                       r.outcome == HOLO_COMP_OUTCOME_OK && r.complete == 1 &&
                       r.has_more == 0 && r.next_cursor == NULL &&
                       r.occurrence_count == 115;
            omitted = 3 + r.occurrence_count == 118 && 118 < 121 &&
                      skip[0][0] != '\0' && skip[1][0] != '\0' &&
                      skip[2][0] != '\0' && !occ_has_key(&r, skip[0]) &&
                      !occ_has_key(&r, skip[1]) && !occ_has_key(&r, skip[2]);
            holo_comp_traverse_result_clear(&r);
        }
        check("forward-jump deep-000: prefix-6 cursor is ACCEPTED and finishes "
              "with complete=1 (trust model)",
              accepted);
        check("forward-jump deep-000: prefix-6 forward jump silently omits "
              "deep-003..005 (client has 3+115=118 of 121, complete=1)",
              omitted);
        free(d1);
        free(d2);
        free(forged);
    }

    /* ---- 3. album-01: near-completion state (8 occurrences total) ---- */
    {
        char *a1 = NULL;
        char note_key[HOLO_COMP_MAX_KEY];
        char *t1 = NULL, *t2 = NULL, *t3 = NULL, *forged = NULL;
        int accepted = 0, omitted = 0;
        note_key[0] = '\0';
        memset(&r, 0, sizeof(r));
        q = mkreq("album-01", 64, 0, 0, 7, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("forward-jump album-01: client page 1 issued (7 of 8 occurrences)",
              e == HOLO_COMP_OK && r.occurrence_count == 7 &&
                  r.has_more == 1 && r.next_cursor != NULL);
        a1 = r.next_cursor;
        r.next_cursor = NULL;
        holo_comp_traverse_result_clear(&r);
        if (a1 != NULL) {
            memset(&r, 0, sizeof(r));
            q = mkreq("album-01", 64, 0, 0, 7, 0, a1);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            check("forward-jump album-01: store reaches the last item from "
                  "page 1",
                  e == HOLO_COMP_OK && r.complete == 1 &&
                      r.occurrence_count == 1 && r.next_cursor == NULL);
            if (r.occurrence_count == 1) {
                snprintf(note_key, sizeof(note_key), "%s",
                         r.occurrences[0].node_key);
            }
            holo_comp_traverse_result_clear(&r);
        }
        /* Key holder builds the genuinely reachable near-completion state:
         * all 7 items processed (root next_child 6 -> 7), `expanded` includes
         * the last item's node, visits 7 -> 8.  No store-issued cursor exists
         * for this state (it is one DFS step before completion), but the
         * prefix replay accepts it because it is a real prefix. */
        if (a1 != NULL && note_key[0] != '\0') {
            t1 = cursor_tamper_frame_flag_at(a1, 0, 3, "7");
            t2 = t1 != NULL ? cursor_tamper_field(t1, "v", "8") : NULL;
            t3 = t2 != NULL ? cursor_expanded_append(t2, note_key) : NULL;
            forged = t3 != NULL ? cursor_retag_with_key(t3, key) : NULL;
        }
        check("forward-jump album-01: key holder builds and re-signs the "
              "near-completion state (root next_child=7, v=8)",
              forged != NULL);
        if (forged != NULL) {
            /* The client already received 7 occurrences; the near-completion
             * state says "nothing left" and completes immediately. */
            memset(&r, 0, sizeof(r));
            q = mkreq("album-01", 64, 0, 0, 64, 0, forged);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            accepted = e == HOLO_COMP_OK &&
                       r.outcome == HOLO_COMP_OUTCOME_OK && r.complete == 1 &&
                       r.has_more == 0 && r.next_cursor == NULL &&
                       r.occurrence_count == 0;
            omitted = 7 + r.occurrence_count == 7 && 7 < 8 &&
                      note_key[0] != '\0' && !occ_has_key(&r, note_key);
            holo_comp_traverse_result_clear(&r);
        }
        check("forward-jump album-01: near-completion cursor is ACCEPTED: 0 "
              "more occurrences and complete=1 (trust model)",
              accepted);
        check("forward-jump album-01: near-completion forward jump silently "
              "omits the last of 8 occurrences (client has 7, complete=1)",
              omitted);
        free(a1);
        free(t1);
        free(t2);
        free(t3);
        free(forged);
    }

    holo_comp_close(store);
}

/* F1: cross close/open stale cursor rejection and unmodified cross-open
 * continuation; other-store rejection at equal generation/manifest. */
static void test_cursor_cross_open(HoloObjRefRegistry *offline) {
    char dir[768];
    char copy_dir[768];
    char src[896];
    char dst[896];
    char err[256];
    HoloCompositionStore *store = NULL;
    HoloCompositionStore *copy = NULL;
    HoloCompTraverseRequest q;
    HoloCompTraverseResult r;
    HoloCompError e;
    TBuf b;
    char *c1 = NULL;
    char *c2 = NULL;
    char *data = NULL;
    size_t len = 0;

    snprintf(dir, sizeof(dir), "%s/xopen-store", g_root);
    mkdir_or_die(dir);
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("cross-open: create store", e == HOLO_COMP_OK && store != NULL);
    if (store == NULL) {
        return;
    }
    tb_init(&b);
    ITEMS_BEGIN(&b);
    tb_item(&b, 1, "sub A", "repo-src", "p03r02", "snap-0003", "ocr-text",
            "", "", SHA_TEXT);
    ITEMS_END(&b);
    check("cross-open: put x-sub (p03r02)",
          put_comp(store, &b, "x-sub", "repo-album", "snap-0001", "sub") ==
              HOLO_COMP_OK);
    tb_free(&b);
    tb_init(&b);
    ITEMS_BEGIN(&b);
    tb_comp_ref_item(&b, 1, "sub first", "x-sub");
    tb_addf(&b, ",");
    tb_comp_ref_item(&b, 2, "sub again", "x-sub");
    ITEMS_END(&b);
    check("cross-open: put x-root",
          put_comp(store, &b, "x-root", "repo-album", "snap-0001", "root") ==
              HOLO_COMP_OK);
    tb_free(&b);
    holo_comp_close(store);
    store = NULL;

    /* Reopen (generation resets to 1): full traversal and page1 cursor. */
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("cross-open: reopen unmodified", e == HOLO_COMP_OK && store != NULL);
    if (store == NULL) {
        return;
    }
    memset(&r, 0, sizeof(r));
    q = mkreq("x-root", 64, 0, 0, 0, 0, NULL);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("cross-open: full traversal has 4 occurrences",
          e == HOLO_COMP_OK && r.complete == 1 && r.occurrence_count == 4);
    holo_comp_traverse_result_clear(&r);
    memset(&r, 0, sizeof(r));
    q = mkreq("x-root", 64, 0, 0, 2, 0, NULL);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("cross-open: page1 cursor", e == HOLO_COMP_OK &&
                                          r.has_more == 1 &&
                                          r.occurrence_count == 2 &&
                                          r.next_cursor != NULL);
    c1 = r.next_cursor;
    r.next_cursor = NULL;
    holo_comp_traverse_result_clear(&r);
    holo_comp_close(store);
    store = NULL;

    /* Byte-identical copy at the same generation. */
    snprintf(copy_dir, sizeof(copy_dir), "%s/xopen-copy", g_root);
    mkdir_or_die(copy_dir);
    snprintf(src, sizeof(src), "%s/FORMAT", dir);
    snprintf(dst, sizeof(dst), "%s/FORMAT", copy_dir);
    check("cross-open: copy FORMAT", read_whole(src, &data, &len) == 0 &&
                                         write_whole(dst, data, len) == 0);
    free(data);
    data = NULL;
    snprintf(src, sizeof(src), "%s/compositions.json", dir);
    snprintf(dst, sizeof(dst), "%s/compositions.json", copy_dir);
    check("cross-open: copy manifest", read_whole(src, &data, &len) == 0 &&
                                           write_whole(dst, data, len) == 0);
    free(data);
    data = NULL;
    snprintf(src, sizeof(src), "%s/cursor.key", dir);
    snprintf(dst, sizeof(dst), "%s/cursor.key", copy_dir);
    check("cross-open: copy cursor.key (same key, different directory)",
          read_whole(src, &data, &len) == 0 &&
              write_whole(dst, data, len) == 0);
    free(data);
    data = NULL;

    /* Unmodified cross-open: old cursor continues exactly (2 + 2 = 4). */
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("cross-open: reopen for unmodified continuation",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        HoloCompOccurrence *occ;
        memset(&r, 0, sizeof(r));
        q = mkreq("x-root", 64, 0, 0, 2, 0, c1);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("cross-open: unmodified cursor continues to completion",
              e == HOLO_COMP_OK && r.complete == 1 &&
                  r.occurrence_count == 2 && r.visits == 4 &&
                  r.next_cursor == NULL);
        occ = r.occurrence_count == 2 ? r.occurrences : NULL;
        check("cross-open: resumed page is p03r02 then duplicate x-sub",
              occ != NULL && str_eq(occ[0].object, "p03r02") &&
                  occ[1].kind == HOLO_COMP_NODE_COMPOSITION &&
                  str_eq(occ[1].comp_id, "x-sub") && occ[1].duplicate == 1);
        holo_comp_traverse_result_clear(&r);
        holo_comp_close(store);
        store = NULL;
    }

    /* Same manifest and generation, different store directory -> reject. */
    e = holo_comp_open(copy_dir, 0, &copy, err, sizeof(err));
    check("cross-open: open identical copy", e == HOLO_COMP_OK && copy != NULL);
    if (copy != NULL) {
        memset(&r, 0, sizeof(r));
        q = mkreq("x-root", 64, 0, 0, 2, 0, c1);
        e = holo_comp_traverse(copy, offline, &q, &r, NULL, 0);
        check("cross-open: cursor from another store directory is rejected",
              e == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.error == HOLO_COMP_ERR_CURSOR_INVALID &&
                  strstr(r.error_detail, "directory") != NULL);
        holo_comp_traverse_result_clear(&r);
        holo_comp_close(copy);
        copy = NULL;
    }
    free(c1);
    c1 = NULL;

    /* Fresh page1 cursor (generation=1), then modify the store across
     * close/open; the old cursor must be rejected by manifest binding. */
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("cross-open: reopen for stale cursor", e == HOLO_COMP_OK &&
                                                     store != NULL);
    if (store == NULL) {
        return;
    }
    memset(&r, 0, sizeof(r));
    q = mkreq("x-root", 64, 0, 0, 3, 0, NULL);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("cross-open: page1 cursor (3 occurrences)",
          e == HOLO_COMP_OK && r.occurrence_count == 3 &&
              r.next_cursor != NULL);
    c2 = r.next_cursor;
    r.next_cursor = NULL;
    holo_comp_traverse_result_clear(&r);
    holo_comp_close(store);
    store = NULL;

    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("cross-open: reopen to modify store", e == HOLO_COMP_OK &&
                                                   store != NULL);
    if (store != NULL) {
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_item(&b, 1, "sub B", "repo-src", "p07r01", "snap-0003",
                "ocr-text", "", "", SHA_TEXT);
        ITEMS_END(&b);
        e = put_comp(store, &b, "x-sub", "repo-album", "snap-0001", "sub");
        check("cross-open: replace x-sub with p07r01", e == HOLO_COMP_OK);
        tb_free(&b);
        holo_comp_close(store);
        store = NULL;
    }
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("cross-open: reopen after modification", e == HOLO_COMP_OK &&
                                                       store != NULL);
    if (store != NULL) {
        memset(&r, 0, sizeof(r));
        q = mkreq("x-root", 64, 0, 0, 3, 0, c2);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("cross-open: stale cursor after close/open store change is "
              "rejected",
              e == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.error == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.complete == 0 && r.has_more == 0 &&
                  r.next_cursor == NULL && r.occurrence_count == 0);
        holo_comp_traverse_result_clear(&r);
        memset(&r, 0, sizeof(r));
        q = mkreq("x-root", 64, 0, 0, 0, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("cross-open: current full traversal sees the new item",
              e == HOLO_COMP_OK && r.complete == 1 &&
                  r.occurrence_count == 4 &&
                  str_eq(r.occurrences[2].object, "p07r01"));
        holo_comp_traverse_result_clear(&r);
        holo_comp_close(store);
        store = NULL;
    }
    free(c2);
}

/* ------------------------------------------------------------------------- */
/* F2/R2B-1: cursor.key lifecycle, key rotation, keyless stores and copies    */
/* ------------------------------------------------------------------------- */
static int copy_file_whole(const char *src, const char *dst) {
    char *data = NULL;
    size_t len = 0;
    int rc;
    if (read_whole(src, &data, &len) != 0) {
        return -1;
    }
    rc = write_whole(dst, data, len);
    free(data);
    return rc;
}

static void test_key_to_hex(const unsigned char key[32], char out[65]) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = digits[key[i] >> 4];
        out[i * 2 + 1] = digits[key[i] & 0x0F];
    }
    out[64] = '\0';
}

static void test_cursor_key_lifecycle(HoloObjRefRegistry *offline) {
    char main_dir[768];
    char dir[768];
    char copy_dir[768];
    char src[896];
    char dst[896];
    char path[896];
    char err[512];
    char key_sha[65];
    char key_sha2[65];
    char key_hex[65];
    HoloCompositionStore *store = NULL;
    HoloCompositionStore *copy = NULL;
    HoloCompTraverseRequest q;
    HoloCompTraverseResult r;
    HoloCompError e;
    TBuf b;
    char *c1 = NULL;
    char *c2 = NULL;
    char *m1 = NULL;
    char *data = NULL;
    size_t len = 0;
    unsigned char key[32], key2[32];
    static const char newkey[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static const char otherkey[] =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    /* ---- 1. key format, uniqueness, read-only preservation ---- */
    snprintf(main_dir, sizeof(main_dir), "%s/main-store", g_root);
    snprintf(path, sizeof(path), "%s/cursor.key", main_dir);
    check("key: main-store has cursor.key", path_exists(path));
    check("key: cursor.key is 65 bytes (64 lowercase hex + LF)",
          read_whole(path, &data, &len) == 0 && len == 65 &&
              data[64] == '\n');
    free(data);
    data = NULL;
    check("key: cursor.key decodes to 32 bytes",
          test_read_cursor_key(main_dir, key) == 0);
    {
        char xdir[768];
        snprintf(xdir, sizeof(xdir), "%s/xopen-store", g_root);
        snprintf(path, sizeof(path), "%s/cursor.key", xdir);
        check("key: xopen-store has its own cursor.key", path_exists(path));
        check("key: independent stores get distinct random keys",
              test_read_cursor_key(xdir, key2) == 0 &&
                  memcmp(key, key2, 32) != 0);
    }
    snprintf(path, sizeof(path), "%s/cursor.key", main_dir);
    file_sha(path, key_sha);
    e = holo_comp_open(main_dir, 0, &store, err, sizeof(err));
    check("key: read-only open of keyed store",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        HoloCompComposeResult cr;
        memset(&cr, 0, sizeof(cr));
        check("key: compose on keyed store ok",
              holo_comp_compose(store, offline, "album-01", &cr, NULL, 0) ==
                  HOLO_COMP_OK);
        holo_comp_compose_result_clear(&cr);
        memset(&r, 0, sizeof(r));
        q = mkreq("album-01", 64, 0, 0, 0, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key: full traverse on keyed store ok",
              e == HOLO_COMP_OK && r.complete == 1);
        holo_comp_traverse_result_clear(&r);
        e = holo_comp_put_composition(
            store,
            "{\"id\":\"key-bad\",\"repo\":\"repo-album\","
            "\"snapshot\":\"snap-0001\",\"items\":[],\"trigger\":1}",
            err, sizeof(err));
        check("key: rejected put on keyed store",
              e == HOLO_COMP_ERR_AUTO_TRIGGER_FORBIDDEN);
        holo_comp_close(store);
        store = NULL;
    }
    file_sha(path, key_sha2);
    check("key: read/open/compose/traverse/rejected put leave cursor.key "
          "unchanged",
          str_eq(key_sha, key_sha2));
    e = holo_comp_open(main_dir, 1, &store, err, sizeof(err));
    check("key: create=1 on existing keyed store",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        holo_comp_close(store);
        store = NULL;
    }
    file_sha(path, key_sha2);
    check("key: create=1 on an existing store never rewrites cursor.key",
          str_eq(key_sha, key_sha2));

    /* ---- 2. legacy store without a key: reads/puts work, cursors do not ---- */
    snprintf(dir, sizeof(dir), "%s/keyless-store", g_root);
    mkdir_or_die(dir);
    snprintf(src, sizeof(src), "%s/FORMAT", main_dir);
    snprintf(dst, sizeof(dst), "%s/FORMAT", dir);
    check("keyless: copy FORMAT", copy_file_whole(src, dst) == 0);
    snprintf(src, sizeof(src), "%s/compositions.json", main_dir);
    snprintf(dst, sizeof(dst), "%s/compositions.json", dir);
    check("keyless: copy manifest", copy_file_whole(src, dst) == 0);
    snprintf(path, sizeof(path), "%s/cursor.key", dir);
    check("keyless: copy has no cursor.key", !path_exists(path));
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("keyless: open without a key still works",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        HoloCompComposeResult cr;
        memset(&cr, 0, sizeof(cr));
        check("keyless: compose works",
              holo_comp_compose(store, offline, "album-01", &cr, NULL, 0) ==
                  HOLO_COMP_OK);
        holo_comp_compose_result_clear(&cr);
        memset(&r, 0, sizeof(r));
        q = mkreq("album-01", 64, 0, 0, 0, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("keyless: full traversal works (no cursor needed)",
              e == HOLO_COMP_OK && r.complete == 1 &&
                  r.occurrence_count == 8 && r.next_cursor == NULL);
        holo_comp_traverse_result_clear(&r);
        memset(&r, 0, sizeof(r));
        q = mkreq("album-01", 64, 0, 0, 2, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("keyless: paginated traversal -> CURSOR_INVALID (no key), no "
              "partial output",
              e == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.error == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.complete == 0 && r.has_more == 0 &&
                  r.next_cursor == NULL && r.occurrence_count == 0 &&
                  strstr(r.error_detail, "cursor.key") != NULL);
        holo_comp_traverse_result_clear(&r);
        e = holo_comp_put_composition(
            store,
            "{\"id\":\"keyless-extra\",\"repo\":\"repo-album\","
            "\"snapshot\":\"snap-0001\",\"items\":[]}",
            err, sizeof(err));
        check("keyless: put works without a key", e == HOLO_COMP_OK);
        holo_comp_close(store);
        store = NULL;
    }
    check("keyless: no cursor.key was created by open/read/traverse/put",
          !path_exists(path));
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("keyless: create=1 on a keyless existing store",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        holo_comp_close(store);
        store = NULL;
    }
    check("keyless: create=1 does not create a key for an existing store",
          !path_exists(path));

    /* ---- 3. key rotation / malformed / missing key on a keyed store ---- */
    snprintf(dir, sizeof(dir), "%s/key-store", g_root);
    mkdir_or_die(dir);
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("key-store: create store", e == HOLO_COMP_OK && store != NULL);
    if (store == NULL) {
        return;
    }
    snprintf(path, sizeof(path), "%s/cursor.key", dir);
    check("key-store: cursor.key created with the store", path_exists(path));
    check("key-store: key decodes to 32 bytes",
          test_read_cursor_key(dir, key) == 0);
    file_sha(path, key_sha);
    tb_init(&b);
    ITEMS_BEGIN(&b);
    ITEMS_END(&b);
    check("key-store: put k-leaf",
          put_comp(store, &b, "k-leaf", "repo-album", "snap-0001", "leaf") ==
              HOLO_COMP_OK);
    tb_free(&b);
    tb_init(&b);
    ITEMS_BEGIN(&b);
    tb_comp_ref_item(&b, 1, "first leaf", "k-leaf");
    tb_addf(&b, ",");
    tb_comp_ref_item(&b, 2, "second leaf", "k-leaf");
    ITEMS_END(&b);
    check("key-store: put k-root",
          put_comp(store, &b, "k-root", "repo-album", "snap-0001", "root") ==
              HOLO_COMP_OK);
    tb_free(&b);
    file_sha(path, key_sha2);
    check("key-store: puts do not change cursor.key",
          str_eq(key_sha, key_sha2));
    memset(&r, 0, sizeof(r));
    q = mkreq("k-root", 64, 0, 0, 2, 0, NULL);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("key-store: page1 issues a cursor",
          e == HOLO_COMP_OK && r.has_more == 1 &&
              r.occurrence_count == 2 && r.next_cursor != NULL);
    c1 = r.next_cursor;
    r.next_cursor = NULL;
    holo_comp_traverse_result_clear(&r);
    if (c1 == NULL) {
        holo_comp_close(store);
        return;
    }
    /* Same handle: key change on disk invalidates the old cursor because the
     * key is re-read for every cursor operation. */
    write_whole(path, otherkey, strlen(otherkey));
    memset(&r, 0, sizeof(r));
    q = mkreq("k-root", 64, 0, 0, 2, 0, c1);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("key-store: key file change invalidates an old cursor (same open "
          "handle)",
          e == HOLO_COMP_ERR_CURSOR_INVALID &&
              r.error == HOLO_COMP_ERR_CURSOR_INVALID &&
              r.complete == 0 && r.has_more == 0 &&
              r.next_cursor == NULL && r.occurrence_count == 0 &&
              strstr(r.error_detail, "authentication") != NULL);
    holo_comp_traverse_result_clear(&r);
    /* Restoring the original key makes the old cursor valid again. */
    test_key_to_hex(key, key_hex);
    write_whole(path, key_hex, 64);
    memset(&r, 0, sizeof(r));
    q = mkreq("k-root", 64, 0, 0, 2, 0, c1);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("key-store: original cursor works again after the key is restored",
          e == HOLO_COMP_OK && r.complete == 1 &&
              r.occurrence_count == 1 &&
              r.occurrences[0].duplicate == 1);
    holo_comp_traverse_result_clear(&r);
    /* Rotate the key (new key on disk, reopen): old cursor rejected. */
    write_whole(path, newkey, strlen(newkey));
    holo_comp_close(store);
    store = NULL;
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("key-store: reopen with a rotated key",
          e == HOLO_COMP_OK && store != NULL);
    if (store == NULL) {
        free(c1);
        return;
    }
    memset(&r, 0, sizeof(r));
    q = mkreq("k-root", 64, 0, 0, 2, 0, c1);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("key-store: old cursor rejected after key rotation + reopen",
          e == HOLO_COMP_ERR_CURSOR_INVALID &&
              r.error == HOLO_COMP_ERR_CURSOR_INVALID &&
              r.complete == 0 && r.has_more == 0 &&
              r.next_cursor == NULL && r.occurrence_count == 0 &&
              strstr(r.error_detail, "authentication") != NULL);
    holo_comp_traverse_result_clear(&r);
    memset(&r, 0, sizeof(r));
    q = mkreq("k-root", 64, 0, 0, 2, 0, NULL);
    e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
    check("key-store: fresh cursor under the rotated key",
          e == HOLO_COMP_OK && r.has_more == 1 && r.next_cursor != NULL);
    c2 = r.next_cursor;
    r.next_cursor = NULL;
    holo_comp_traverse_result_clear(&r);
    if (c2 != NULL) {
        memset(&r, 0, sizeof(r));
        q = mkreq("k-root", 64, 0, 0, 2, 0, c2);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key-store: cursor under the rotated key resumes",
              e == HOLO_COMP_OK && r.complete == 1 &&
                  r.occurrence_count == 1 &&
                  r.occurrences[0].duplicate == 1);
        holo_comp_traverse_result_clear(&r);
        free(c2);
        c2 = NULL;
    }
    /* Malformed key: open/full traversal still work; cursors are refused and
     * the malformed key is not repaired. */
    write_whole(path, "not-a-valid-key", 15);
    holo_comp_close(store);
    store = NULL;
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("key-store: malformed key does not block open",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        memset(&r, 0, sizeof(r));
        q = mkreq("k-root", 64, 0, 0, 2, 0, c1);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key-store: cursor with a malformed key -> CURSOR_INVALID",
              e == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.complete == 0 && r.has_more == 0 &&
                  r.next_cursor == NULL && r.occurrence_count == 0 &&
                  strstr(r.error_detail, "malformed") != NULL);
        holo_comp_traverse_result_clear(&r);
        memset(&r, 0, sizeof(r));
        q = mkreq("k-root", 64, 0, 0, 2, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key-store: paginated traversal with a malformed key -> "
              "CURSOR_INVALID, no partial output",
              e == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.complete == 0 && r.has_more == 0 &&
                  r.next_cursor == NULL && r.occurrence_count == 0);
        holo_comp_traverse_result_clear(&r);
        memset(&r, 0, sizeof(r));
        q = mkreq("k-root", 64, 0, 0, 0, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key-store: full traversal still works with a malformed key",
              e == HOLO_COMP_OK && r.complete == 1 &&
                  r.occurrence_count == 3);
        holo_comp_traverse_result_clear(&r);
        holo_comp_close(store);
        store = NULL;
    }
    check("key-store: malformed cursor.key is not repaired by open/read",
          read_whole(path, &data, &len) == 0 && len == 15 &&
              memcmp(data, "not-a-valid-key", 15) == 0);
    free(data);
    data = NULL;
    /* Missing key: open/read/put work; cursors are refused; no key is made. */
    check("key-store: remove cursor.key", holo_remove(path) == 0);
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("key-store: open with missing key",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        memset(&r, 0, sizeof(r));
        q = mkreq("k-root", 64, 0, 0, 2, 0, c1);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key-store: cursor with missing key -> CURSOR_INVALID",
              e == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.error == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.complete == 0 && r.has_more == 0 &&
                  r.next_cursor == NULL && r.occurrence_count == 0 &&
                  strstr(r.error_detail, "cursor.key") != NULL);
        holo_comp_traverse_result_clear(&r);
        memset(&r, 0, sizeof(r));
        q = mkreq("k-root", 64, 0, 0, 2, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key-store: paginated traversal with missing key -> "
              "CURSOR_INVALID, no partial output",
              e == HOLO_COMP_ERR_CURSOR_INVALID &&
                  r.complete == 0 && r.has_more == 0 &&
                  r.next_cursor == NULL && r.occurrence_count == 0);
        holo_comp_traverse_result_clear(&r);
        memset(&r, 0, sizeof(r));
        q = mkreq("k-root", 64, 0, 0, 0, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key-store: full traversal still works with missing key",
              e == HOLO_COMP_OK && r.complete == 1 &&
                  r.occurrence_count == 3);
        holo_comp_traverse_result_clear(&r);
        e = holo_comp_put_composition(
            store,
            "{\"id\":\"k-extra\",\"repo\":\"repo-album\","
            "\"snapshot\":\"snap-0001\",\"items\":[]}",
            err, sizeof(err));
        check("key-store: put works with missing key", e == HOLO_COMP_OK);
        holo_comp_close(store);
        store = NULL;
    }
    check("key-store: missing cursor.key is not recreated by open/read/put",
          !path_exists(path));
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("key-store: create=1 with missing key",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        holo_comp_close(store);
        store = NULL;
    }
    check("key-store: create=1 does not recreate a missing key",
          !path_exists(path));
    free(c1);
    c1 = NULL;

    /* ---- 4. same manifest/generation, other store directory ---- */
    e = holo_comp_open(main_dir, 0, &store, err, sizeof(err));
    check("key-copy: open main store", e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        memset(&r, 0, sizeof(r));
        q = mkreq("doc-A", 64, 0, 0, 2, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key-copy: main-store cursor", e == HOLO_COMP_OK &&
                                                  r.next_cursor != NULL);
        m1 = r.next_cursor;
        r.next_cursor = NULL;
        holo_comp_traverse_result_clear(&r);
        holo_comp_close(store);
        store = NULL;
    }
    if (m1 == NULL) {
        return;
    }
    for (int variant = 0; variant < 3; variant++) {
        const char *suffix = variant == 0 ? "samekey"
                                          : (variant == 1 ? "otherkey"
                                                          : "nokey");
        const char *want = variant == 0   ? "directory"
                           : variant == 1 ? "authentication"
                                          : "cursor.key";
        const char *label = variant == 0
                                ? "same key copied"
                                : (variant == 1 ? "different key"
                                                : "no key");
        snprintf(copy_dir, sizeof(copy_dir), "%s/key-copy-%s", g_root,
                 suffix);
        mkdir_or_die(copy_dir);
        snprintf(src, sizeof(src), "%s/FORMAT", main_dir);
        snprintf(dst, sizeof(dst), "%s/FORMAT", copy_dir);
        check("key-copy: copy FORMAT", copy_file_whole(src, dst) == 0);
        snprintf(src, sizeof(src), "%s/compositions.json", main_dir);
        snprintf(dst, sizeof(dst), "%s/compositions.json", copy_dir);
        check("key-copy: copy manifest", copy_file_whole(src, dst) == 0);
        if (variant == 0) {
            snprintf(src, sizeof(src), "%s/cursor.key", main_dir);
            snprintf(dst, sizeof(dst), "%s/cursor.key", copy_dir);
            check("key-copy: copy cursor.key", copy_file_whole(src, dst) == 0);
        } else if (variant == 1) {
            snprintf(dst, sizeof(dst), "%s/cursor.key", copy_dir);
            check("key-copy: write a different key",
                  write_whole(dst, otherkey, strlen(otherkey)) == 0);
        }
        e = holo_comp_open(copy_dir, 0, &copy, err, sizeof(err));
        check("key-copy: open copy", e == HOLO_COMP_OK && copy != NULL);
        if (copy != NULL) {
            char label2[256];
            memset(&r, 0, sizeof(r));
            q = mkreq("doc-A", 64, 0, 0, 2, 0, m1);
            e = holo_comp_traverse(copy, offline, &q, &r, NULL, 0);
            snprintf(label2, sizeof(label2),
                     "key-copy (%s): main-store cursor -> CURSOR_INVALID",
                     label);
            check(label2, e == HOLO_COMP_ERR_CURSOR_INVALID &&
                              r.error == HOLO_COMP_ERR_CURSOR_INVALID &&
                              r.complete == 0 && r.has_more == 0 &&
                              r.next_cursor == NULL &&
                              r.occurrence_count == 0 &&
                              strstr(r.error_detail, want) != NULL);
            holo_comp_traverse_result_clear(&r);
            holo_comp_close(copy);
            copy = NULL;
        }
    }
    free(m1);
    m1 = NULL;

    /* ---- 5. key creation atomicity: blocked cursor.key.tmp ---- */
    snprintf(dir, sizeof(dir), "%s/key-block", g_root);
    mkdir_or_die(dir);
    snprintf(path, sizeof(path), "%s/cursor.key.tmp", dir);
    mkdir_or_die(path);
    err[0] = '\0';
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("key-block: new store with blocked cursor.key.tmp -> "
          "ATOMIC_WRITE_FAILED",
          e == HOLO_COMP_ERR_ATOMIC_WRITE_FAILED && store == NULL &&
              strstr(err, "cursor key") != NULL);
    snprintf(path, sizeof(path), "%s/FORMAT", dir);
    check("key-block: failed key creation left no FORMAT",
          !path_exists(path));
    snprintf(path, sizeof(path), "%s/compositions.json", dir);
    check("key-block: failed key creation left no manifest",
          !path_exists(path));
    snprintf(path, sizeof(path), "%s/cursor.key", dir);
    check("key-block: failed key creation left no cursor.key",
          !path_exists(path));
    snprintf(path, sizeof(path), "%s/cursor.key.tmp", dir);
    check("key-block: remove blocking temp dir",
          holo_remove_tree_all(path) == 0);
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("key-block: retry after unblocking succeeds",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        holo_comp_close(store);
        store = NULL;
    }
    snprintf(path, sizeof(path), "%s/FORMAT", dir);
    check("key-block: retry wrote FORMAT", path_exists(path));
    snprintf(path, sizeof(path), "%s/compositions.json", dir);
    check("key-block: retry wrote manifest", path_exists(path));
    snprintf(path, sizeof(path), "%s/cursor.key", dir);
    check("key-block: retry wrote cursor.key", path_exists(path));

    /* An existing store with a blocked cursor.key.tmp still opens and
     * paginates: existing stores never write the key. */
    snprintf(dir, sizeof(dir), "%s/key-block2", g_root);
    mkdir_or_die(dir);
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("key-block2: create store", e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        tb_init(&b);
        ITEMS_BEGIN(&b);
        ITEMS_END(&b);
        check("key-block2: put leaf",
              put_comp(store, &b, "kb-leaf", "repo-album", "snap-0001",
                       "leaf") == HOLO_COMP_OK);
        tb_free(&b);
        tb_init(&b);
        ITEMS_BEGIN(&b);
        tb_comp_ref_item(&b, 1, "leaf", "kb-leaf");
        ITEMS_END(&b);
        check("key-block2: put root",
              put_comp(store, &b, "kb-root", "repo-album", "snap-0001",
                       "root") == HOLO_COMP_OK);
        tb_free(&b);
        holo_comp_close(store);
        store = NULL;
    }
    snprintf(path, sizeof(path), "%s/cursor.key", dir);
    file_sha(path, key_sha);
    snprintf(path, sizeof(path), "%s/cursor.key.tmp", dir);
    mkdir_or_die(path);
    e = holo_comp_open(dir, 0, &store, err, sizeof(err));
    check("key-block2: open create=0 with blocked cursor.key.tmp",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        holo_comp_close(store);
        store = NULL;
    }
    e = holo_comp_open(dir, 1, &store, err, sizeof(err));
    check("key-block2: open create=1 with blocked cursor.key.tmp",
          e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        memset(&r, 0, sizeof(r));
        q = mkreq("kb-root", 64, 0, 0, 1, 0, NULL);
        e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
        check("key-block2: paginated traversal still issues a cursor",
              e == HOLO_COMP_OK && r.has_more == 1 &&
                  r.next_cursor != NULL);
        c1 = r.next_cursor;
        r.next_cursor = NULL;
        holo_comp_traverse_result_clear(&r);
        if (c1 != NULL) {
            memset(&r, 0, sizeof(r));
            q = mkreq("kb-root", 64, 0, 0, 1, 0, c1);
            e = holo_comp_traverse(store, offline, &q, &r, NULL, 0);
            check("key-block2: cursor resumes to completion",
                  e == HOLO_COMP_OK && r.complete == 1 &&
                      r.occurrence_count == 1);
            holo_comp_traverse_result_clear(&r);
            free(c1);
            c1 = NULL;
        }
        holo_comp_close(store);
        store = NULL;
    }
    snprintf(path, sizeof(path), "%s/cursor.key", dir);
    file_sha(path, key_sha2);
    check("key-block2: blocked cursor.key.tmp did not change cursor.key",
          str_eq(key_sha, key_sha2));
    snprintf(path, sizeof(path), "%s/cursor.key.tmp", dir);
    holo_remove_tree_all(path);
}

/* ------------------------------------------------------------------------- */
/* Main                                                                       */
/* ------------------------------------------------------------------------- */
int main(void) {
    char regdir[512];
    char regdir_online[512];
    char regdir_unmounted[512];
    char main_store_dir[512];
    HoloObjRefRegistry *offline = NULL;
    HoloObjRefRegistry *online = NULL;
    HoloObjRefRegistry *unmounted = NULL;
    HoloCompositionStore *store = NULL;
    HoloCompError e;
    char err[256];
    char sha[65];
    int y, x;

    temp_root(g_root, sizeof(g_root));
    if (path_exists(g_root)) {
        holo_remove_tree_all(g_root);
    }
    mkdir_or_die(g_root);

    /* Independent G01 byte/digest self-check. */
    for (y = 0; y < 4; y++) {
        for (x = 0; x < 4; x++) {
            size_t off = ((size_t)y * 4 + (size_t)x) * 3;
            page_img[off + 0] = (unsigned char)(x * 50);
            page_img[off + 1] = (unsigned char)(y * 60);
            page_img[off + 2] = (unsigned char)(100 + x + y);
        }
    }
    for (y = 0; y < 2; y++) {
        for (x = 0; x < 2; x++) {
            size_t off = ((size_t)y * 2 + (size_t)x) * 3;
            page_crop[off + 0] = (unsigned char)(x * 50);
            page_crop[off + 1] = (unsigned char)(y * 60);
            page_crop[off + 2] = (unsigned char)(100 + x + y);
        }
    }
    holo_sha256_hex(pages3_text, strlen(pages3_text), sha);
    check("G01 pages.tsv 771 bytes + digest", strlen(pages3_text) == 771 &&
          str_eq(sha, SHA_PAGES3));
    holo_sha256_hex(p03r02_text, strlen(p03r02_text), sha);
    check("G01 p03r02/p07r01 text digest", str_eq(sha, SHA_TEXT));
    holo_sha256_hex(p04r01_text, strlen(p04r01_text), sha);
    check("G01 p04r01 text digest", str_eq(sha, SHA_P04R01));
    holo_sha256_hex(p07r02_text, strlen(p07r02_text), sha);
    check("G01 p07r02 text digest", str_eq(sha, SHA_P07R02));
    holo_sha256_hex(note_text, strlen(note_text), sha);
    check("G01 note digest", str_eq(sha, SHA_NOTE));
    holo_sha256_hex(ext_text, strlen(ext_text), sha);
    check("synthetic external text digest", str_eq(sha, SHA_EXT));
    holo_sha256_hex(page_img, sizeof(page_img), sha);
    check("synthetic 4x4 page image digest", str_eq(sha, SHA_IMG));
    holo_sha256_hex(page_crop, sizeof(page_crop), sha);
    check("synthetic 2x2 crop digest", str_eq(sha, SHA_CROP));

    /* Error-code vocabulary: K1 names/outcomes + module codes. */
    check("error names: K1 codes delegate to the K1 table",
          str_eq(holo_comp_error_name(HOLO_COMP_ERR_REFERENCE_CYCLE),
                 "REFERENCE_CYCLE") &&
              str_eq(holo_comp_error_name(HOLO_COMP_ERR_EXTERNAL_REPO_OFFLINE),
                     "EXTERNAL_REPO_OFFLINE") &&
              str_eq(holo_comp_error_name(HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED),
                     "DEPTH_BUDGET_EXCEEDED") &&
              str_eq(holo_comp_error_name(HOLO_COMP_OK), "OK"));
    check("error names: module codes are distinct",
          str_eq(holo_comp_error_name(HOLO_COMP_ERR_COMPOSITION_CORRUPT),
                 "COMPOSITION_CORRUPT") &&
              str_eq(holo_comp_error_name(HOLO_COMP_ERR_CURSOR_INVALID),
                     "CURSOR_INVALID") &&
              str_eq(holo_comp_error_name(
                         HOLO_COMP_ERR_COMPOSITION_FORMAT_UNKNOWN),
                     "COMPOSITION_FORMAT_UNKNOWN"));
    check("error outcomes: K1 unavailable reasons vs rejections vs module",
          holo_comp_error_outcome(HOLO_COMP_ERR_EXTERNAL_REPO_OFFLINE) ==
                  HOLO_COMP_OUTCOME_UNAVAILABLE &&
              holo_comp_error_outcome(
                  HOLO_COMP_ERR_REQUIRED_DEPENDENCY_MISSING) ==
                  HOLO_COMP_OUTCOME_UNAVAILABLE &&
              holo_comp_error_outcome(HOLO_COMP_ERR_REFERENCE_CYCLE) ==
                  HOLO_COMP_OUTCOME_REJECTED &&
              holo_comp_error_outcome(HOLO_COMP_ERR_COMPOSITION_CORRUPT) ==
                  HOLO_COMP_OUTCOME_REJECTED);

    snprintf(regdir, sizeof(regdir), "%s/registry", g_root);
    snprintf(regdir_online, sizeof(regdir_online), "%s/registry-online",
             g_root);
    snprintf(regdir_unmounted, sizeof(regdir_unmounted),
             "%s/registry-unmounted", g_root);
    offline = setup_registry(regdir, 0);
    online = setup_registry(regdir_online, 1);
    unmounted = setup_registry(regdir_unmounted, 2);
    if (offline == NULL || online == NULL || unmounted == NULL) {
        printf("FAIL could not build registries\n");
        return 1;
    }

    test_store_lifecycle();
    test_open_error_details();

    snprintf(main_store_dir, sizeof(main_store_dir), "%s/main-store", g_root);
    e = holo_comp_open(main_store_dir, 0, &store, err, sizeof(err));
    check("open main store for evaluation", e == HOLO_COMP_OK && store != NULL);
    if (store != NULL) {
        test_compose_offline(store, offline);
        test_compose_online(store, online);
        test_compose_unmounted(store, unmounted);
        test_traverse_album(store, offline);
        test_traverse_deep(store, offline);
        test_traverse_cycles_errors(store, offline);
        test_budgets_cursor(store, offline);
        test_provenance(store, offline);
        test_promoted_selector(offline);
        test_cursor_integrity(store, offline);
        test_cursor_forward_jump(offline);
        test_cursor_cross_open(offline);
        test_cursor_key_lifecycle(offline);
        test_no_auto_side_effects(store, offline);
        test_missing_dep();
        test_reorder_in_place();
        holo_comp_close(store);
    }

    holo_objref_close(offline);
    holo_objref_close(online);
    holo_objref_close(unmounted);
    holo_remove_tree_all(g_root);
    printf("SUMMARY pass=%d fail=%d\n", passes, failures);
    if (failures == 0) {
        printf("ALL COMPOSITION TESTS PASSED\n");
    }
    return failures == 0 ? 0 : 1;
}
