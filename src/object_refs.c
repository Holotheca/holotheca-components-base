/* SPDX-License-Identifier: Apache-2.0 */
/*
 * holo-object-refs: object / facet / version registration and
 * holo.object-ref.v1 reference resolution (M4.1, card A02).
 *
 * Design notes, storage layout and the K1 boundary are documented in
 * include/holo/object_refs.h.  This file is C99 and depends only on the
 * sibling components: holo-json (reader), holo-sha256, holo-io (UTF-8 paths
 * and atomic replace) and holo-set (HOLOCHN1 chunk for content-addressed
 * blobs).  No other repository is touched; no network, no threads, no
 * automatic workflows: every registry change is an explicit API call.
 */
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#define objref_mkdir(path) _mkdir(path)
#else
#include <sys/stat.h>
#define objref_mkdir(path) mkdir(path, 0700)
#endif

#include "holo/io.h"
#include "holo/json.h"
#include "holo/object_refs.h"
#include "holo/set.h"
#include "holo/sha256.h"

/* ------------------------------------------------------------------------- */
/* Caps (documented in the header; checked, never silently truncated)         */
/*                                                                           */
/* Every buffer below holds the maximum value length PLUS the trailing NUL:   */
/* repo 64, object 128, snapshot 128, unit 64, generation 127 (K1 gives       */
/* gen-[0-9]{4,} no upper bound; A02 documents 127 bytes as its registration  */
/* capacity), entry_id/annotation key 64.  Values longer than the maximum are  */
/* rejected by the API with the documented error code, never truncated.       */
/* ------------------------------------------------------------------------- */
#define R_REPO 65
#define R_OBJ 129
#define R_SNAP 129
#define R_UNIT 65
#define R_GEN 128
#define R_ROLE 32
#define R_SRC 32
#define R_KIND 32
#define R_DOC 64
#define R_REGION 128
#define R_NEEDLE 256
#define R_ENTRY 65
#define R_SPACEKEY 192
#define R_SHA 65
#define R_ANNOT_KEY 65
#define R_ANNOT_VAL 1024
#define R_OPREF 128
#define R_TIME 64
#define R_OPER 64
#define R_PATH 1024

#define MAX_FACETS 8
#define MAX_INTRODUCED 64
#define MAX_ANNOTATIONS 8
#define MAX_UNITS 16
#define MAX_PINS 16
#define MAX_MANIFEST_BYTES (64u * 1024u * 1024u)

/* ------------------------------------------------------------------------- */
/* Internal records                                                           */
/* ------------------------------------------------------------------------- */
typedef struct {
    char source[R_SRC];
    char sha[R_SHA];
} ObjPin;

typedef struct {
    char unit[R_UNIT];
    char generation[R_GEN];
} ObjUnit;

typedef struct {
    char repo[R_REPO];
    char id[R_SNAP];
    char status[16];    /* committed | reclaimed */
    char retention[32]; /* page-preserving | text-only | ... */
    ObjUnit units[MAX_UNITS];
    size_t unit_count;
    ObjPin pins[MAX_PINS];
    size_t pin_count;
} ObjSnapshot;

typedef struct {
    char repo[R_REPO];
    char kind[16];   /* local | external */
    char status[16]; /* mounted | unmounted | offline */
    char mounted[R_SNAP];
    char current[R_SNAP];
    char fallback[R_SNAP];
} ObjRepo;

typedef struct {
    char repo[R_REPO];
    char unit[R_UNIT];
    char source[R_SRC];
    char generation[R_GEN];
    char sha[R_SHA];
    long long bytes;
} ObjSpace;

typedef struct {
    char role[R_ROLE];
    char media[32];
} ObjFacetDecl;

typedef struct {
    char key[R_ANNOT_KEY];
    char value[R_ANNOT_VAL];
} ObjAnnotation;

typedef struct {
    char repo[R_REPO];
    char object[R_OBJ];
    char kind[R_KIND];
    char unit[R_UNIT];
    int has_unit;
    char default_facet[R_ROLE];
    int has_default;
    ObjFacetDecl facets[MAX_FACETS];
    size_t facet_count;
    char introduced[MAX_INTRODUCED][R_SNAP];
    size_t introduced_count;
    ObjAnnotation annotations[MAX_ANNOTATIONS];
    size_t annotation_count;
    int promoted;
    char pf_repo[R_REPO];
    char pf_object[R_OBJ];
    char pf_facet[R_ROLE];
    char pf_snapshot[R_SNAP];
} ObjObject;

typedef struct {
    char repo[R_REPO];
    char object[R_OBJ];
    char facet[R_ROLE];
    char generation[R_GEN]; /* "" for unitless objects */
    int has_content;
    char content_sha[R_SHA];
    long long content_bytes;
    char space_source[R_SRC]; /* "" => facet content is its own space */
    int has_span;
    long long span_start;
    long long span_end;
    long long width;
    long long height;
    char precision[16];
    long long page; /* 0 => none; pages are 1-based */
    char doc[R_DOC];
    char region[R_REGION];
    int has_line_offset;
    long long line_offset;
} ObjBinding;

typedef struct {
    char kind[16]; /* "promoted_from" */
    char from_repo[R_REPO];
    char from_object[R_OBJ];
    char from_facet[R_ROLE];
    char to_repo[R_REPO];
    char to_object[R_OBJ];
    char to_facet[R_ROLE];
    char snapshot[R_SNAP];
    char to_sha[R_SHA];       /* content digest the source is pinned to */
    char operation_ref[R_OPREF];
    char recorded_at[R_TIME];
    char recorded_by[R_OPER];
} ObjProv;

typedef struct {
    char entry_id[R_ENTRY];
    char route[8]; /* "facet" | "node" */
    char repo[R_REPO];
    char object[R_OBJ];
    char facet[R_ROLE];
    char needle[R_NEEDLE];
    char snapshot[R_SNAP];
    char unit[R_UNIT];
    char space_key[R_SPACEKEY];
    long long start;
    long long end;
} ObjIndexEntry;

typedef struct {
    char sha[R_SHA];
    long long bytes;
} ObjBlob;

struct HoloObjRefRegistry {
    char dir[768];
    ObjRepo *repos;
    size_t repo_count, repo_cap;
    ObjSnapshot *snapshots;
    size_t snapshot_count, snapshot_cap;
    ObjSpace *spaces;
    size_t space_count, space_cap;
    ObjObject *objects;
    size_t object_count, object_cap;
    ObjBinding *bindings;
    size_t binding_count, binding_cap;
    ObjProv *provenance;
    size_t provenance_count, provenance_cap;
    ObjIndexEntry *index;
    size_t index_count, index_cap;
    ObjBlob *blobs;
    size_t blob_count, blob_cap;
    /* Blobs present in the last committed manifest / chunk.  New blobs
     * appended by an in-flight mutation are [committed_blobs, blob_count). */
    size_t committed_blobs;
    /* Exact bytes of the last committed registry.json: rollback source and
     * idempotent-write detector. */
    char *last_manifest;
    size_t last_manifest_len;
};

/* Defined with the resolver; also used by promotion. */
static const char *snapshot_pin_failure(const HoloObjRefRegistry *reg,
                                        const ObjSnapshot *snap);

/* ------------------------------------------------------------------------- */
/* Error names / outcomes (K1 §11.1, §11.2)                                  */
/* ------------------------------------------------------------------------- */
static const char *const k1_error_names[64] = {
    "REF_FORMAT_INVALID",
    "UNKNOWN_REF_VERSION",
    "REF_FIELD_REQUIRED",
    "REF_FIELD_UNKNOWN",
    "REF_TYPE_INVALID",
    "REPO_ID_INVALID",
    "OBJECT_ID_INVALID",
    "PATH_NOT_IDENTITY",
    "URL_NOT_IDENTITY",
    "VOLUME_NOT_IDENTITY",
    "PART_NOT_IDENTITY",
    "CURSOR_NOT_IDENTITY",
    "MUTABLE_CURRENT_FORBIDDEN",
    "VERSION_KIND_FORBIDDEN",
    "GENERATION_ID_INVALID",
    "SNAPSHOT_ID_INVALID",
    "FACET_ROLE_UNSUPPORTED",
    "FACET_MEDIA_MISMATCH",
    "SELECTOR_KIND_UNSUPPORTED",
    "SELECTOR_NOT_ALLOWED_FOR_FACET",
    "REPO_UNKNOWN",
    "REPO_NOT_MOUNTED",
    "EXTERNAL_REPO_OFFLINE",
    "VERSION_NOT_FOUND",
    "VERSION_NOT_RETAINED",
    "UNIT_UNKNOWN",
    "SNAPSHOT_CORRUPT",
    "OBJECT_NOT_FOUND",
    "OBJECT_NOT_IN_VERSION",
    "FACET_NOT_FOUND",
    "FACET_REQUIRED",
    "BYTE_RANGE_INVALID",
    "BYTE_RANGE_OUT_OF_BOUNDS",
    "BYTE_RANGE_OUTSIDE_OBJECT",
    "BYTE_RANGE_NOT_ON_CHAR_BOUNDARY",
    "INVALID_UTF8",
    "DIGEST_FORMAT_INVALID",
    "DIGEST_MISMATCH",
    "RECT_INVALID",
    "RECT_OUT_OF_BOUNDS",
    "COORDINATE_SPACE_INVALID",
    "PRECISION_REQUIRED",
    "PRECISION_NOT_AVAILABLE",
    "PRECISION_CLAIM_VIOLATION",
    "IMAGE_TEXT_ONLY_VARIANT",
    "IMAGE_MISSING_PAGE_IMAGE",
    "REQUIRED_DEPENDENCY_MISSING",
    "DEPENDENCY_UNKNOWN",
    "REFERENCE_CYCLE",
    "REFERENCE_UNKNOWN",
    "DEPTH_BUDGET_EXCEEDED",
    "PROVENANCE_TARGET_UNKNOWN",
    "PROVENANCE_FOLLOW_FORBIDDEN",
    "REFERENCE_SET_UNCERTAIN",
    "SNAPSHOT_PROTECTED",
    "READER_LEASE_ACTIVE",
    "WRITER_LOCKED",
    "ATOMIC_WRITE_FAILED",
    "SNAPSHOT_INCOMPLETE",
    "INCOMPLETE_DERIVATION_RECORD",
    "DERIVATION_CONFLICT",
    "AUTO_TRIGGER_FORBIDDEN",
    "ORCHESTRATION_FORBIDDEN",
    "PLUGIN_NOT_INSTALLED"
};

const char *holo_objref_error_name(HoloObjRefError error) {
    if (error == HOLO_OBJREF_OK) {
        return "OK";
    }
    if ((int)error >= 1 && (int)error <= 64) {
        return k1_error_names[(int)error - 1];
    }
    switch (error) {
    case HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN:
        return "REGISTRY_FORMAT_UNKNOWN";
    case HOLO_OBJREF_ERR_REGISTRY_CORRUPT:
        return "REGISTRY_CORRUPT";
    case HOLO_OBJREF_ERR_IO:
        return "IO_ERROR";
    case HOLO_OBJREF_ERR_INVALID_ARGUMENT:
        return "INVALID_ARGUMENT";
    case HOLO_OBJREF_ERR_REGISTRATION_CONFLICT:
        return "REGISTRATION_CONFLICT";
    case HOLO_OBJREF_ERR_NOT_FOUND:
        return "NOT_FOUND";
    case HOLO_OBJREF_ERR_OUT_OF_MEMORY:
        return "OUT_OF_MEMORY";
    case HOLO_OBJREF_ERR_UNSUPPORTED_PHASE:
        return "UNSUPPORTED_PHASE";
    default:
        return "UNKNOWN_ERROR";
    }
}

HoloObjRefOutcome holo_objref_error_outcome(HoloObjRefError error) {
    if (error == HOLO_OBJREF_OK) {
        return HOLO_OBJREF_OUTCOME_OK;
    }
    switch (error) {
    case HOLO_OBJREF_ERR_REPO_NOT_MOUNTED:
    case HOLO_OBJREF_ERR_EXTERNAL_REPO_OFFLINE:
    case HOLO_OBJREF_ERR_VERSION_NOT_RETAINED:
    case HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT:
    case HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE:
    case HOLO_OBJREF_ERR_REQUIRED_DEPENDENCY_MISSING:
    case HOLO_OBJREF_ERR_PLUGIN_NOT_INSTALLED:
        return HOLO_OBJREF_OUTCOME_UNAVAILABLE;
    default:
        return HOLO_OBJREF_OUTCOME_REJECTED;
    }
}

const char *holo_objref_outcome_name(HoloObjRefOutcome outcome) {
    switch (outcome) {
    case HOLO_OBJREF_OUTCOME_OK:
        return "ok";
    case HOLO_OBJREF_OUTCOME_DEGRADED:
        return "degraded";
    case HOLO_OBJREF_OUTCOME_UNAVAILABLE:
        return "unavailable";
    case HOLO_OBJREF_OUTCOME_PARTIAL:
        return "partial";
    case HOLO_OBJREF_OUTCOME_REJECTED:
        return "rejected";
    default:
        return "unknown";
    }
}

static const char *role_default_media(const char *role) {
    if (strcmp(role, "ocr-text") == 0 || strcmp(role, "text-file") == 0 ||
        strcmp(role, "note") == 0) {
        return "text/plain; charset=utf-8";
    }
    if (strcmp(role, "region-image") == 0 || strcmp(role, "page-image") == 0 ||
        strcmp(role, "enhanced-image") == 0) {
        return "image/rgb888";
    }
    return NULL;
}

const char *holo_objref_role_media(const char *role) {
    if (role == NULL) {
        return NULL;
    }
    return role_default_media(role);
}

static int role_is_text(const char *role) {
    return strcmp(role, "ocr-text") == 0 || strcmp(role, "text-file") == 0 ||
           strcmp(role, "note") == 0;
}

static int role_is_image(const char *role) {
    return strcmp(role, "region-image") == 0 ||
           strcmp(role, "page-image") == 0 ||
           strcmp(role, "enhanced-image") == 0;
}

/* ------------------------------------------------------------------------- */
/* Small utilities                                                           */
/* ------------------------------------------------------------------------- */
static HoloObjRefError fail_msg(char *error, size_t error_len,
                                HoloObjRefError err, const char *fmt, ...) {
    if (error != NULL && error_len > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(error, error_len, fmt, ap);
        va_end(ap);
    }
    return err;
}

static int copy_n(char *dst, size_t cap, const char *src, size_t n) {
    if (dst == NULL || cap == 0 || src == NULL || n + 1 > cap) {
        return -1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
    return 0;
}

static int copy_str(char *dst, size_t cap, const char *src) {
    if (src == NULL) {
        if (cap > 0) {
            dst[0] = '\0';
        }
        return 0;
    }
    return copy_n(dst, cap, src, strlen(src));
}

static int str_eq(const char *a, const char *b) {
    return a != NULL && b != NULL && strcmp(a, b) == 0;
}

static int mem_eq(const char *s, size_t n, const char *lit) {
    size_t m = strlen(lit);
    return n == m && memcmp(s, lit, m) == 0;
}

static int mem_eq_ci(const char *s, size_t n, const char *lit) {
    size_t m = strlen(lit);
    size_t i;
    if (n != m) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        unsigned char a = (unsigned char)s[i];
        unsigned char b = (unsigned char)lit[i];
        if (a >= 'A' && a <= 'Z') {
            a = (unsigned char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (unsigned char)(b - 'A' + 'a');
        }
        if (a != b) {
            return 0;
        }
    }
    return 1;
}

static int mem_has_prefix(const char *s, size_t n, const char *lit) {
    size_t m = strlen(lit);
    return n >= m && memcmp(s, lit, m) == 0;
}

static int mem_has_suffix(const char *s, size_t n, const char *lit) {
    size_t m = strlen(lit);
    return n >= m && memcmp(s + n - m, lit, m) == 0;
}

static int mem_contains(const char *s, size_t n, const char *lit) {
    size_t m = strlen(lit);
    size_t i;
    if (m == 0) {
        return 1;
    }
    if (n < m) {
        return 0;
    }
    for (i = 0; i + m <= n; i++) {
        if (memcmp(s + i, lit, m) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Byte-wise substring test for UTF-8 needles (not limited to C literals). */
static int bytes_contains(const unsigned char *hay, size_t hlen,
                          const unsigned char *needle, size_t nlen) {
    size_t i;
    if (hay == NULL || needle == NULL || nlen == 0 || hlen < nlen) {
        return 0;
    }
    for (i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static int is_digit_char(char c) {
    return c >= '0' && c <= '9';
}

static int is_alnum_ascii(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z');
}

static int is_lower_alnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z');
}

/* `[:alnum:]`-style first + `[A-Za-z0-9._-]*` rest; used for object ids, snapshot
 * ids, kind tokens and entry ids. */
static int match_ident(const char *s, size_t n, size_t max_len) {
    size_t i;
    if (s == NULL || n == 0 || n > max_len) {
        return 0;
    }
    if (!is_alnum_ascii(s[0])) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        char c = s[i];
        if (!(is_alnum_ascii(c) || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int match_lower_ident(const char *s, size_t n, size_t max_len) {
    size_t i;
    if (s == NULL || n == 0 || n > max_len) {
        return 0;
    }
    if (!is_lower_alnum(s[0])) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        char c = s[i];
        if (!(is_lower_alnum(c) || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int match_generation(const char *s, size_t n) {
    size_t i;
    if (s == NULL || n < 8 || !mem_has_prefix(s, n, "gen-")) {
        return 0;
    }
    for (i = 4; i < n; i++) {
        if (!is_digit_char(s[i])) {
            return 0;
        }
    }
    return 1;
}

static int match_sha64(const char *s, size_t n) {
    size_t i;
    if (s == NULL || n != 64) {
        return 0;
    }
    for (i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static int is_url_text(const char *s, size_t n) {
    size_t i;
    if (s == NULL || n < 4 || !((s[0] >= 'A' && s[0] <= 'Z') ||
                                (s[0] >= 'a' && s[0] <= 'z'))) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        char c = s[i];
        if (c == ':') {
            return i + 2 < n && s[i + 1] == '/' && s[i + 2] == '/';
        }
        if (!(is_alnum_ascii(c) || c == '+' || c == '.' || c == '-')) {
            return 0;
        }
    }
    return 0;
}

static int is_volume_text(const char *s, size_t n) {
    return mem_contains(s, n, ".chunk") || mem_contains(s, n, ".part-") ||
           mem_has_suffix(s, n, ".holoset");
}

static int is_part_text(const char *s, size_t n) {
    size_t i;
    if (s == NULL || n < 6 || !mem_has_prefix(s, n, "part-")) {
        return 0;
    }
    for (i = 5; i < n; i++) {
        if (!is_digit_char(s[i])) {
            return 0;
        }
    }
    return 1;
}

static int is_cursor_text(const char *s, size_t n) {
    size_t i = 6;
    if (s == NULL || n < 6 || !mem_eq_ci(s, 6, "cursor")) {
        return 0;
    }
    if (n == 6) {
        return 1;
    }
    if (s[6] == '-' || s[6] == '_') {
        i = 7;
        if (n == i) {
            return 0;
        }
    }
    for (; i < n; i++) {
        if (!is_digit_char(s[i])) {
            return 0;
        }
    }
    return 1;
}

/* K1 §2.2(4) / A01 `_validate_version`: a snapshot id that starts with
 * "cursor" (case-insensitive) is a call cursor, not an identity.  This is
 * broader than `is_cursor_text` (which mirrors CURSOR_OBJ_RE for objects). */
static int is_cursor_prefix(const char *s, size_t n) {
    return s != NULL && n >= 6 && mem_eq_ci(s, 6, "cursor");
}

static int has_path_text(const char *s, size_t n, int repo_mode) {
    size_t i;
    if (s == NULL) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (s[i] == '\\' || s[i] == '/' || s[i] == ':') {
            return 1;
        }
    }
    if (n >= 2 && s[0] == '.' && s[1] == '.') {
        return 1;
    }
    if (repo_mode && n >= 1 && s[0] == '.') {
        return 1;
    }
    return 0;
}

static int is_mutable_pointer(const char *s, size_t n) {
    return (n == 1 && s[0] == '*') || mem_eq_ci(s, n, "current") ||
           mem_eq_ci(s, n, "fallback") || mem_eq_ci(s, n, "latest");
}

/* --- UTF-8 (mirrors tests/check_object_refs.py utf8_boundaries) ----------- */
static size_t utf8_step(const unsigned char *s, size_t n, size_t i) {
    unsigned char b0 = s[i];
    if (b0 < 0x80) {
        return 1;
    }
    if (b0 >= 0xC2 && b0 <= 0xDF) {
        if (i + 1 < n && s[i + 1] >= 0x80 && s[i + 1] <= 0xBF) {
            return 2;
        }
        return 1;
    }
    if (b0 >= 0xE0 && b0 <= 0xEF) {
        int ok = i + 2 < n && s[i + 1] >= 0x80 && s[i + 1] <= 0xBF &&
                 s[i + 2] >= 0x80 && s[i + 2] <= 0xBF &&
                 !(b0 == 0xE0 && s[i + 1] < 0xA0) &&
                 !(b0 == 0xED && s[i + 1] >= 0xA0);
        return ok ? 3 : 1;
    }
    if (b0 >= 0xF0 && b0 <= 0xF4) {
        int ok = i + 3 < n && s[i + 1] >= 0x80 && s[i + 1] <= 0xBF &&
                 s[i + 2] >= 0x80 && s[i + 2] <= 0xBF &&
                 s[i + 3] >= 0x80 && s[i + 3] <= 0xBF &&
                 !(b0 == 0xF0 && s[i + 1] < 0x90) &&
                 !(b0 == 0xF4 && s[i + 1] >= 0x90);
        return ok ? 4 : 1;
    }
    return 1;
}

static int utf8_valid(const unsigned char *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        size_t step = utf8_step(s, n, i);
        if (step == 1) {
            unsigned char b0 = s[i];
            if (b0 >= 0x80) {
                return 0;
            }
        }
        i += step;
    }
    return 1;
}

static int utf8_is_boundary(const unsigned char *s, size_t n, size_t pos) {
    size_t i = 0;
    if (pos > n) {
        return 0;
    }
    while (i < pos) {
        i += utf8_step(s, n, i);
    }
    return i == pos;
}

/* --- sha256 helpers ------------------------------------------------------- */
static void sha_hex(const void *data, size_t len, char out[R_SHA]) {
    holo_sha256_hex(data, len, out);
}

/* ------------------------------------------------------------------------- */
/* Growable string buffer + JSON emitter                                     */
/* ------------------------------------------------------------------------- */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} StrBuf;

static void sb_init(StrBuf *sb) {
    memset(sb, 0, sizeof(*sb));
}

static void sb_free(StrBuf *sb) {
    free(sb->data);
    memset(sb, 0, sizeof(*sb));
}

static int sb_reserve(StrBuf *sb, size_t extra) {
    size_t need;
    size_t cap;
    char *next;
    if (sb->oom) {
        return -1;
    }
    need = sb->len + extra + 1;
    if (need <= sb->cap) {
        return 0;
    }
    cap = sb->cap ? sb->cap : 256;
    while (cap < need) {
        cap *= 2;
    }
    next = (char *)realloc(sb->data, cap);
    if (next == NULL) {
        sb->oom = 1;
        return -1;
    }
    sb->data = next;
    sb->cap = cap;
    return 0;
}

static int sb_append(StrBuf *sb, const char *s, size_t n) {
    if (sb_reserve(sb, n) != 0) {
        return -1;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

static int sb_puts(StrBuf *sb, const char *s) {
    return sb_append(sb, s, strlen(s));
}

static int sb_putc(StrBuf *sb, char c) {
    return sb_append(sb, &c, 1);
}

static int sb_printf(StrBuf *sb, const char *fmt, ...) {
    char tmp[128];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) {
        sb->oom = 1;
        return -1;
    }
    if ((size_t)n < sizeof(tmp)) {
        return sb_append(sb, tmp, (size_t)n);
    }
    if (sb_reserve(sb, (size_t)n) != 0) {
        return -1;
    }
    va_start(ap, fmt);
    vsnprintf(sb->data + sb->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    sb->len += (size_t)n;
    return 0;
}

/* JSON string literal (quotes included); escapes `"`, `\` and U+0000..U+001F;
 * non-ASCII UTF-8 is emitted raw, matching K1 §2.3's canonical style. */
static int sb_json_string(StrBuf *sb, const char *s) {
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    if (sb_putc(sb, '"') != 0) {
        return -1;
    }
    while (*p != '\0') {
        unsigned char c = *p++;
        if (c == '"' || c == '\\') {
            char esc[2];
            esc[0] = '\\';
            esc[1] = (char)c;
            if (sb_append(sb, esc, 2) != 0) {
                return -1;
            }
        } else if (c < 0x20) {
            if (sb_printf(sb, "\\u%04x", (unsigned)c) != 0) {
                return -1;
            }
        } else if (sb_append(sb, (const char *)&c, 1) != 0) {
            return -1;
        }
    }
    return sb_putc(sb, '"');
}

static int sb_kv_str(StrBuf *sb, const char *key, const char *value) {
    if (sb_putc(sb, ',') != 0 || sb_json_string(sb, key) != 0 ||
        sb_putc(sb, ':') != 0 || sb_json_string(sb, value) != 0) {
        return -1;
    }
    return 0;
}

static int sb_kv_ll(StrBuf *sb, const char *key, long long value) {
    if (sb_putc(sb, ',') != 0 || sb_json_string(sb, key) != 0 ||
        sb_putc(sb, ':') != 0 || sb_printf(sb, "%lld", value) != 0) {
        return -1;
    }
    return 0;
}

static int sb_kv_null(StrBuf *sb, const char *key) {
    if (sb_putc(sb, ',') != 0 || sb_json_string(sb, key) != 0 ||
        sb_puts(sb, ":null") != 0) {
        return -1;
    }
    return 0;
}

/* Emits `"key":null` or `"key":"value"` for an optional string. */
static int sb_kv_opt_str(StrBuf *sb, const char *key, const char *value) {
    if (value == NULL || value[0] == '\0') {
        return sb_kv_null(sb, key);
    }
    return sb_kv_str(sb, key, value);
}

/* ------------------------------------------------------------------------- */
/* Path helpers                                                              */
/* ------------------------------------------------------------------------- */
static int join_path(char *out, size_t cap, const char *dir, const char *name) {
    int n = snprintf(out, cap, "%s/%s", dir, name);
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* Reads a whole file.  *exists is set to 0 when the path is definitely absent
 * (a path_state of 0); any other failure is an error.  Buffer is malloc'd and
 * NUL-terminated. */
static int read_file_optional(const char *path, char **out, size_t *out_len,
                              size_t max_len, int *exists, char *error,
                              size_t error_len) {
    FILE *file;
    long size;
    char *data;
    size_t got;
    *out = NULL;
    *out_len = 0;
    if (exists != NULL) {
        *exists = 0;
    }
    {
        int state = holo_path_state(path);
        if (state == 0) {
            return 0;
        }
        if (state < 0) {
            fail_msg(error, error_len, HOLO_OBJREF_ERR_IO,
                     "cannot determine state of %s", path);
            return -1;
        }
    }
    if (exists != NULL) {
        *exists = 1;
    }
    file = holo_fopen(path, "rb");
    if (file == NULL) {
        fail_msg(error, error_len, HOLO_OBJREF_ERR_IO, "cannot open %s", path);
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        fail_msg(error, error_len, HOLO_OBJREF_ERR_IO, "cannot seek %s", path);
        return -1;
    }
    size = ftell(file);
    if (size < 0 || (unsigned long)size > max_len) {
        fclose(file);
        fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                 "%s is too large or unreadable", path);
        return -1;
    }
    rewind(file);
    data = (char *)malloc((size_t)size + 1);
    if (data == NULL) {
        fclose(file);
        fail_msg(error, error_len, HOLO_OBJREF_ERR_OUT_OF_MEMORY,
                 "out of memory reading %s", path);
        return -1;
    }
    got = size > 0 ? fread(data, 1, (size_t)size, file) : 0;
    if (got != (size_t)size || ferror(file)) {
        free(data);
        fclose(file);
        fail_msg(error, error_len, HOLO_OBJREF_ERR_IO, "short read on %s",
                 path);
        return -1;
    }
    fclose(file);
    data[got] = '\0';
    *out = data;
    *out_len = got;
    return 0;
}

static int write_whole_file(const char *path, const void *data, size_t len,
                            char *error, size_t error_len) {
    FILE *file = holo_fopen(path, "wb");
    int ok;
    if (file == NULL) {
        fail_msg(error, error_len, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                 "cannot open %s for writing", path);
        return -1;
    }
    ok = (len == 0 || fwrite(data, 1, len, file) == len) && fflush(file) == 0;
    if (fclose(file) != 0) {
        ok = 0;
    }
    if (!ok) {
        holo_remove(path);
        fail_msg(error, error_len, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                 "write failed for %s", path);
        return -1;
    }
    return 0;
}

/* Writes `dir/<tmp_name>` then atomically replaces `dir/<final_name>`.
 * The destination is never absent; on any failure the temp is removed and the
 * old destination (if any) is intact. */
static int atomic_replace_file(const char *dir, const char *tmp_name,
                               const char *final_name, const void *data,
                               size_t len, char *error, size_t error_len) {
    char tmp[R_PATH];
    char final[R_PATH];
    char detail[256];
    if (join_path(tmp, sizeof(tmp), dir, tmp_name) != 0 ||
        join_path(final, sizeof(final), dir, final_name) != 0) {
        fail_msg(error, error_len, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                 "registry path is too long");
        return -1;
    }
    if (write_whole_file(tmp, data, len, detail, sizeof(detail)) != 0) {
        fail_msg(error, error_len, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                 "%s", detail);
        return -1;
    }
    if (holo_file_replace_atomic(tmp, final, detail, sizeof(detail)) != 0) {
        holo_remove(tmp);
        fail_msg(error, error_len, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                 "cannot replace %s: %s", final, detail);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Manifest serialization: deterministic, insertion-ordered, LF terminated.   */
/* ------------------------------------------------------------------------- */
static int serialize_manifest(const HoloObjRefRegistry *reg, char **out,
                              size_t *out_len) {
    StrBuf sb;
    size_t i, j;
    sb_init(&sb);
    if (sb_puts(&sb, "{\"format\":\"") != 0 ||
        sb_puts(&sb, HOLO_OBJREF_REGISTRY_FORMAT) != 0 ||
        sb_puts(&sb, "\",\"repos\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < reg->repo_count; i++) {
        const ObjRepo *r = &reg->repos[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"repo\":") != 0 || sb_json_string(&sb, r->repo) != 0 ||
            sb_kv_str(&sb, "kind", r->kind) != 0 ||
            sb_kv_str(&sb, "status", r->status) != 0 ||
            sb_kv_opt_str(&sb, "mounted", r->mounted) != 0 ||
            sb_kv_opt_str(&sb, "current", r->current) != 0 ||
            sb_kv_opt_str(&sb, "fallback", r->fallback) != 0 ||
            sb_putc(&sb, '}') != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "],\"snapshots\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < reg->snapshot_count; i++) {
        const ObjSnapshot *s = &reg->snapshots[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"repo\":") != 0 || sb_json_string(&sb, s->repo) != 0 ||
            sb_kv_str(&sb, "id", s->id) != 0 ||
            sb_kv_str(&sb, "status", s->status) != 0 ||
            sb_kv_str(&sb, "retention", s->retention) != 0 ||
            sb_puts(&sb, ",\"units\":[") != 0) {
            goto oom;
        }
        for (j = 0; j < s->unit_count; j++) {
            if (j > 0 && sb_putc(&sb, ',') != 0) {
                goto oom;
            }
            if (sb_puts(&sb, "{\"unit\":") != 0 ||
                sb_json_string(&sb, s->units[j].unit) != 0 ||
                sb_kv_str(&sb, "generation", s->units[j].generation) != 0 ||
                sb_putc(&sb, '}') != 0) {
                goto oom;
            }
        }
        if (sb_puts(&sb, "],\"pins\":[") != 0) {
            goto oom;
        }
        for (j = 0; j < s->pin_count; j++) {
            if (j > 0 && sb_putc(&sb, ',') != 0) {
                goto oom;
            }
            if (sb_puts(&sb, "{\"source\":") != 0 ||
                sb_json_string(&sb, s->pins[j].source) != 0 ||
                sb_kv_str(&sb, "sha256", s->pins[j].sha) != 0 ||
                sb_putc(&sb, '}') != 0) {
                goto oom;
            }
        }
        if (sb_puts(&sb, "]}") != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "],\"spaces\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < reg->space_count; i++) {
        const ObjSpace *sp = &reg->spaces[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"repo\":") != 0 ||
            sb_json_string(&sb, sp->repo) != 0 ||
            sb_kv_str(&sb, "unit", sp->unit) != 0 ||
            sb_kv_str(&sb, "source", sp->source) != 0 ||
            sb_kv_str(&sb, "generation", sp->generation) != 0 ||
            sb_kv_str(&sb, "sha256", sp->sha) != 0 ||
            sb_kv_ll(&sb, "bytes", sp->bytes) != 0 || sb_putc(&sb, '}') != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "],\"objects\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < reg->object_count; i++) {
        const ObjObject *o = &reg->objects[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"repo\":") != 0 || sb_json_string(&sb, o->repo) != 0 ||
            sb_kv_str(&sb, "object", o->object) != 0 ||
            sb_kv_str(&sb, "kind", o->kind) != 0 ||
            sb_kv_opt_str(&sb, "unit", o->has_unit ? o->unit : NULL) != 0 ||
            sb_kv_opt_str(&sb, "default_facet",
                          o->has_default ? o->default_facet : NULL) != 0 ||
            sb_puts(&sb, ",\"facets\":[") != 0) {
            goto oom;
        }
        for (j = 0; j < o->facet_count; j++) {
            if (j > 0 && sb_putc(&sb, ',') != 0) {
                goto oom;
            }
            if (sb_puts(&sb, "{\"role\":") != 0 ||
                sb_json_string(&sb, o->facets[j].role) != 0 ||
                sb_kv_str(&sb, "media", o->facets[j].media) != 0 ||
                sb_putc(&sb, '}') != 0) {
                goto oom;
            }
        }
        if (sb_puts(&sb, "],\"introduced\":[") != 0) {
            goto oom;
        }
        for (j = 0; j < o->introduced_count; j++) {
            if (j > 0 && sb_putc(&sb, ',') != 0) {
                goto oom;
            }
            if (sb_json_string(&sb, o->introduced[j]) != 0) {
                goto oom;
            }
        }
        if (sb_puts(&sb, "],\"annotations\":[") != 0) {
            goto oom;
        }
        for (j = 0; j < o->annotation_count; j++) {
            if (j > 0 && sb_putc(&sb, ',') != 0) {
                goto oom;
            }
            if (sb_puts(&sb, "{\"key\":") != 0 ||
                sb_json_string(&sb, o->annotations[j].key) != 0 ||
                sb_kv_str(&sb, "value", o->annotations[j].value) != 0 ||
                sb_putc(&sb, '}') != 0) {
                goto oom;
            }
        }
        if (sb_puts(&sb, "],\"promoted_from\":") != 0) {
            goto oom;
        }
        if (!o->promoted) {
            if (sb_puts(&sb, "null}") != 0) {
                goto oom;
            }
        } else {
            if (sb_puts(&sb, "{\"repo\":") != 0 ||
                sb_json_string(&sb, o->pf_repo) != 0 ||
                sb_kv_str(&sb, "object", o->pf_object) != 0 ||
                sb_kv_str(&sb, "facet", o->pf_facet) != 0 ||
                sb_kv_str(&sb, "snapshot", o->pf_snapshot) != 0 ||
                sb_puts(&sb, "}}") != 0) {
                goto oom;
            }
        }
    }
    if (sb_puts(&sb, "],\"bindings\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < reg->binding_count; i++) {
        const ObjBinding *b = &reg->bindings[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"repo\":") != 0 || sb_json_string(&sb, b->repo) != 0 ||
            sb_kv_str(&sb, "object", b->object) != 0 ||
            sb_kv_str(&sb, "facet", b->facet) != 0 ||
            sb_kv_str(&sb, "generation", b->generation) != 0 ||
            sb_puts(&sb, ",\"content_sha256\":") != 0) {
            goto oom;
        }
        if (b->has_content) {
            if (sb_json_string(&sb, b->content_sha) != 0) {
                goto oom;
            }
        } else if (sb_puts(&sb, "null") != 0) {
            goto oom;
        }
        if (sb_kv_ll(&sb, "bytes", b->content_bytes) != 0 ||
            sb_kv_opt_str(&sb, "space",
                          b->space_source[0] ? b->space_source : NULL) != 0 ||
            sb_puts(&sb, ",\"span\":") != 0) {
            goto oom;
        }
        if (b->has_span) {
            if (sb_printf(&sb, "[%lld,%lld]", b->span_start, b->span_end) != 0) {
                goto oom;
            }
        } else if (sb_puts(&sb, "null") != 0) {
            goto oom;
        }
        if (sb_kv_ll(&sb, "width", b->width) != 0 ||
            sb_kv_ll(&sb, "height", b->height) != 0 ||
            sb_kv_opt_str(&sb, "precision",
                          b->precision[0] ? b->precision : NULL) != 0 ||
            sb_kv_ll(&sb, "page", b->page) != 0 ||
            sb_kv_opt_str(&sb, "doc", b->doc[0] ? b->doc : NULL) != 0 ||
            sb_kv_opt_str(&sb, "region",
                          b->region[0] ? b->region : NULL) != 0) {
            goto oom;
        }
        if (b->has_line_offset) {
            if (sb_kv_ll(&sb, "line_offset", b->line_offset) != 0) {
                goto oom;
            }
        } else if (sb_kv_null(&sb, "line_offset") != 0) {
            goto oom;
        }
        if (sb_putc(&sb, '}') != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "],\"provenance\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < reg->provenance_count; i++) {
        const ObjProv *p = &reg->provenance[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"kind\":") != 0 || sb_json_string(&sb, p->kind) != 0 ||
            sb_kv_str(&sb, "from_repo", p->from_repo) != 0 ||
            sb_kv_str(&sb, "from_object", p->from_object) != 0 ||
            sb_kv_str(&sb, "from_facet", p->from_facet) != 0 ||
            sb_kv_str(&sb, "to_repo", p->to_repo) != 0 ||
            sb_kv_str(&sb, "to_object", p->to_object) != 0 ||
            sb_kv_str(&sb, "to_facet", p->to_facet) != 0 ||
            sb_kv_str(&sb, "snapshot", p->snapshot) != 0 ||
            sb_kv_str(&sb, "to_content_sha256", p->to_sha) != 0 ||
            sb_kv_opt_str(&sb, "operation_ref",
                          p->operation_ref[0] ? p->operation_ref : NULL) != 0 ||
            sb_kv_opt_str(&sb, "recorded_at",
                          p->recorded_at[0] ? p->recorded_at : NULL) != 0 ||
            sb_kv_opt_str(&sb, "recorded_by",
                          p->recorded_by[0] ? p->recorded_by : NULL) != 0 ||
            sb_putc(&sb, '}') != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "],\"index\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < reg->index_count; i++) {
        const ObjIndexEntry *e = &reg->index[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"entry_id\":") != 0 ||
            sb_json_string(&sb, e->entry_id) != 0 ||
            sb_kv_str(&sb, "route", e->route) != 0 ||
            sb_kv_str(&sb, "repo", e->repo) != 0 ||
            sb_kv_str(&sb, "object", e->object) != 0 ||
            sb_kv_str(&sb, "facet", e->facet) != 0 ||
            sb_kv_str(&sb, "needle", e->needle) != 0 ||
            sb_kv_str(&sb, "snapshot", e->snapshot) != 0 ||
            sb_kv_str(&sb, "unit", e->unit) != 0 ||
            sb_kv_str(&sb, "space_key", e->space_key) != 0 ||
            sb_kv_ll(&sb, "start", e->start) != 0 ||
            sb_kv_ll(&sb, "end", e->end) != 0 || sb_putc(&sb, '}') != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "],\"blobs\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < reg->blob_count; i++) {
        const ObjBlob *bl = &reg->blobs[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"sha256\":") != 0 ||
            sb_json_string(&sb, bl->sha) != 0 ||
            sb_kv_ll(&sb, "bytes", bl->bytes) != 0 ||
            sb_puts(&sb, ",\"stored_copies\":1}") != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "]}\n") != 0) {
        goto oom;
    }
    *out = sb.data;
    *out_len = sb.len;
    return 0;
oom:
    sb_free(&sb);
    return -1;
}

/* ------------------------------------------------------------------------- */
/* Identity classification shared by the resolver and the registration API.   */
/* Mirrors tests/check_object_refs.py: the dedicated identity errors are      */
/* checked before patterns, and these checks run before any world lookup.     */
/* ------------------------------------------------------------------------- */
static HoloObjRefError classify_repo(const char *s, size_t n, char *dst,
                                     size_t cap) {
    if (is_url_text(s, n)) {
        return HOLO_OBJREF_ERR_URL_NOT_IDENTITY;
    }
    if (is_volume_text(s, n)) {
        return HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY;
    }
    if (has_path_text(s, n, 1)) {
        return HOLO_OBJREF_ERR_PATH_NOT_IDENTITY;
    }
    if (!match_lower_ident(s, n, 64)) {
        return HOLO_OBJREF_ERR_REPO_ID_INVALID;
    }
    if (copy_n(dst, cap, s, n) != 0) {
        return HOLO_OBJREF_ERR_REPO_ID_INVALID;
    }
    return HOLO_OBJREF_OK;
}

static HoloObjRefError classify_object(const char *s, size_t n, char *dst,
                                       size_t cap) {
    if (is_url_text(s, n)) {
        return HOLO_OBJREF_ERR_URL_NOT_IDENTITY;
    }
    if (is_volume_text(s, n)) {
        return HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY;
    }
    if (is_part_text(s, n)) {
        return HOLO_OBJREF_ERR_PART_NOT_IDENTITY;
    }
    if (is_cursor_text(s, n)) {
        return HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY;
    }
    if (has_path_text(s, n, 0)) {
        return HOLO_OBJREF_ERR_PATH_NOT_IDENTITY;
    }
    if (!match_ident(s, n, 128)) {
        return HOLO_OBJREF_ERR_OBJECT_ID_INVALID;
    }
    if (copy_n(dst, cap, s, n) != 0) {
        return HOLO_OBJREF_ERR_OBJECT_ID_INVALID;
    }
    return HOLO_OBJREF_OK;
}

static HoloObjRefError classify_snapshot_id(const char *s, size_t n, char *dst,
                                            size_t cap) {
    if (is_mutable_pointer(s, n)) {
        return HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN;
    }
    if (is_url_text(s, n)) {
        return HOLO_OBJREF_ERR_URL_NOT_IDENTITY;
    }
    if (has_path_text(s, n, 0)) {
        return HOLO_OBJREF_ERR_PATH_NOT_IDENTITY;
    }
    if (is_cursor_prefix(s, n)) {
        return HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY;
    }
    if (!match_ident(s, n, 128)) {
        return HOLO_OBJREF_ERR_SNAPSHOT_ID_INVALID;
    }
    if (copy_n(dst, cap, s, n) != 0) {
        return HOLO_OBJREF_ERR_SNAPSHOT_ID_INVALID;
    }
    return HOLO_OBJREF_OK;
}

static HoloObjRefError classify_generation(const char *s, size_t n, char *dst,
                                           size_t cap) {
    if (is_mutable_pointer(s, n)) {
        return HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN;
    }
    if (!match_generation(s, n)) {
        return HOLO_OBJREF_ERR_GENERATION_ID_INVALID;
    }
    if (copy_n(dst, cap, s, n) != 0) {
        return HOLO_OBJREF_ERR_GENERATION_ID_INVALID;
    }
    return HOLO_OBJREF_OK;
}

/* ------------------------------------------------------------------------- */
/* Manifest JSON reading helpers                                             */
/* ------------------------------------------------------------------------- */
static int mj_only_keys(const HoloJsonValue *v, const char *const *allowed,
                        size_t allowed_count) {
    size_t i, j;
    if (v == NULL || holo_json_type(v) != HOLO_JSON_OBJECT) {
        return 0;
    }
    for (i = 0; i < holo_json_size(v); i++) {
        const char *k = holo_json_key(v, i);
        int found = 0;
        for (j = 0; j < allowed_count; j++) {
            if (strcmp(k, allowed[j]) == 0) {
                found = 1;
                break;
            }
        }
        if (!found) {
            return 0;
        }
    }
    return 1;
}

/* Optional string: missing/null leaves `dst` untouched.  Embedded NUL and
 * over-long values are rejected (the manifest is not trusted). */
static int mj_str(const HoloJsonValue *obj, const char *key, char *dst,
                  size_t cap) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    const char *s;
    size_t n = 0;
    if (v == NULL || holo_json_type(v) == HOLO_JSON_NULL) {
        return 0;
    }
    if (holo_json_type(v) != HOLO_JSON_STRING) {
        return -1;
    }
    s = holo_json_get_string(v, &n);
    if (s == NULL || memchr(s, '\0', n) != NULL) {
        return -1;
    }
    if (copy_n(dst, cap, s, n) != 0) {
        return -1;
    }
    return 0;
}

/* Integer field: returns 0 and sets *present when the key is a non-null
 * integer; *present = 0 when missing/null; -1 on wrong type. */
static int mj_int(const HoloJsonValue *obj, const char *key, long long *out,
                  int *present) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    if (present != NULL) {
        *present = 0;
    }
    if (v == NULL || holo_json_type(v) == HOLO_JSON_NULL) {
        return 0;
    }
    if (holo_json_type(v) != HOLO_JSON_INTEGER ||
        !holo_json_get_integer(v, out)) {
        return -1;
    }
    if (present != NULL) {
        *present = 1;
    }
    return 0;
}

/* [a,b] pair or null. */
static int mj_pair(const HoloJsonValue *obj, const char *key, long long *a,
                   long long *b, int *present) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    const HoloJsonValue *e0;
    const HoloJsonValue *e1;
    if (present != NULL) {
        *present = 0;
    }
    if (v == NULL || holo_json_type(v) == HOLO_JSON_NULL) {
        return 0;
    }
    if (holo_json_type(v) != HOLO_JSON_ARRAY || holo_json_size(v) != 2) {
        return -1;
    }
    e0 = holo_json_at(v, 0);
    e1 = holo_json_at(v, 1);
    if (e0 == NULL || e1 == NULL || holo_json_type(e0) != HOLO_JSON_INTEGER ||
        holo_json_type(e1) != HOLO_JSON_INTEGER ||
        !holo_json_get_integer(e0, a) || !holo_json_get_integer(e1, b)) {
        return -1;
    }
    if (present != NULL) {
        *present = 1;
    }
    return 0;
}

static int mj_has_array(const HoloJsonValue *obj, const char *key,
                        const HoloJsonValue **out, size_t *count) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    if (v == NULL || holo_json_type(v) != HOLO_JSON_ARRAY) {
        return -1;
    }
    *out = v;
    *count = holo_json_size(v);
    return 0;
}

static int array_room(void **ptr, size_t *cap, size_t count, size_t elem) {
    size_t ncap;
    void *next;
    if (count < *cap) {
        return 0;
    }
    ncap = *cap ? *cap : 8;
    while (ncap <= count) {
        ncap *= 2;
    }
    next = realloc(*ptr, ncap * elem);
    if (next == NULL) {
        return -1;
    }
    *ptr = next;
    *cap = ncap;
    return 0;
}

static void registry_reset_arrays(HoloObjRefRegistry *reg) {
    free(reg->repos);
    free(reg->snapshots);
    free(reg->spaces);
    free(reg->objects);
    free(reg->bindings);
    free(reg->provenance);
    free(reg->index);
    free(reg->blobs);
    reg->repos = NULL;
    reg->snapshots = NULL;
    reg->spaces = NULL;
    reg->objects = NULL;
    reg->bindings = NULL;
    reg->provenance = NULL;
    reg->index = NULL;
    reg->blobs = NULL;
    reg->repo_count = reg->repo_cap = 0;
    reg->snapshot_count = reg->snapshot_cap = 0;
    reg->space_count = reg->space_cap = 0;
    reg->object_count = reg->object_cap = 0;
    reg->binding_count = reg->binding_cap = 0;
    reg->provenance_count = reg->provenance_cap = 0;
    reg->index_count = reg->index_cap = 0;
    reg->blob_count = reg->blob_cap = 0;
    reg->committed_blobs = 0;
}

/* ------------------------------------------------------------------------- */
/* Content blob access (HOLOCHN1 chunk, entries "blobs/<sha256>")             */
/* ------------------------------------------------------------------------- */
static int blob_read_raw(const HoloObjRefRegistry *reg, const char *sha,
                         unsigned char **out, size_t *out_len, char *error,
                         size_t error_len) {
    char chunk_path[R_PATH];
    char entry[80];
    uint8_t *data = NULL;
    size_t len = 0;
    char ebuf[256];
    char actual[R_SHA];
    *out = NULL;
    *out_len = 0;
    if (join_path(chunk_path, sizeof(chunk_path), reg->dir,
                  HOLO_OBJREF_BLOB_CHUNK) != 0) {
        fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                 "registry path is too long");
        return -1;
    }
    snprintf(entry, sizeof(entry), "blobs/%s", sha);
    if (holo_chunk_read_entry(chunk_path, entry, &data, &len, ebuf,
                              sizeof(ebuf)) != 0) {
        fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                 "content blob %s is not readable: %s", sha, ebuf);
        return -1;
    }
    sha_hex(data, len, actual);
    if (!str_eq(actual, sha)) {
        free(data);
        fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                 "content blob %s is corrupt (digest %s)", sha, actual);
        return -1;
    }
    *out = (unsigned char *)data;
    *out_len = len;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Manifest validation (after parse): never trust stored structure.           */
/* ------------------------------------------------------------------------- */
static int is_token_cstr(const char *s, size_t max_len) {
    return match_ident(s, strlen(s), max_len);
}

/* A space or binding may only name a blob that exists in the blob table with
 * the same length; otherwise the manifest is internally inconsistent. */
static int manifest_blob_ok(const HoloObjRefRegistry *reg, const char *sha,
                            long long bytes) {
    size_t i;
    for (i = 0; i < reg->blob_count; i++) {
        if (str_eq(reg->blobs[i].sha, sha)) {
            return reg->blobs[i].bytes == bytes;
        }
    }
    return 0;
}

static int load_err(char *detail, size_t detail_len, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(detail, detail_len, fmt, ap);
    va_end(ap);
    return -1;
}

/* Cross-record integrity (K1 §4.4 / §7.1 / §10.3): provenance targets and
 * index entries must still point at a real, resolvable object/facet/version,
 * and explicit membership must never be vacuous.  Defined after the lookup
 * helpers; called at the end of validate_loaded(). */
static int validate_refs_loaded(const HoloObjRefRegistry *reg, char *detail,
                                size_t detail_len);
static int image_dims_ok(int is_page, int has_content, long long w, long long h,
                         size_t len);

static int validate_loaded(const HoloObjRefRegistry *reg, char *detail,
                           size_t detail_len) {
    size_t i, j, k;
    for (i = 0; i < reg->repo_count; i++) {
        const ObjRepo *r = &reg->repos[i];
        size_t n = strlen(r->repo);
        if (is_url_text(r->repo, n) || is_volume_text(r->repo, n) ||
            has_path_text(r->repo, n, 1) ||
            !match_lower_ident(r->repo, n, 64)) {
            return load_err(detail, detail_len, "repo[%zu] has an invalid id",
                            i);
        }
        if (!str_eq(r->kind, "local") && !str_eq(r->kind, "external")) {
            return load_err(detail, detail_len, "repo %s has an invalid kind",
                            r->repo);
        }
        if (!str_eq(r->status, "mounted") && !str_eq(r->status, "unmounted") &&
            !str_eq(r->status, "offline")) {
            return load_err(detail, detail_len,
                            "repo %s has an invalid status", r->repo);
        }
        {
            const char *ptrs[3];
            ptrs[0] = r->mounted;
            ptrs[1] = r->current;
            ptrs[2] = r->fallback;
            for (j = 0; j < 3; j++) {
                if (ptrs[j][0] != '\0') {
                    size_t pn = strlen(ptrs[j]);
                    if (is_mutable_pointer(ptrs[j], pn) ||
                        is_cursor_prefix(ptrs[j], pn) ||
                        !match_ident(ptrs[j], pn, 128)) {
                        return load_err(detail, detail_len,
                                        "repo %s has an invalid snapshot pointer",
                                        r->repo);
                    }
                }
            }
        }
        for (j = 0; j < i; j++) {
            if (str_eq(reg->repos[j].repo, r->repo)) {
                return load_err(detail, detail_len, "duplicate repo %s",
                                r->repo);
            }
        }
    }
    for (i = 0; i < reg->snapshot_count; i++) {
        const ObjSnapshot *s = &reg->snapshots[i];
        int repo_found = 0;
        if (is_mutable_pointer(s->id, strlen(s->id)) ||
            is_cursor_prefix(s->id, strlen(s->id)) ||
            !match_ident(s->id, strlen(s->id), 128)) {
            return load_err(detail, detail_len,
                            "snapshot[%zu] has an invalid id", i);
        }
        if (!str_eq(s->status, "committed") && !str_eq(s->status, "reclaimed")) {
            return load_err(detail, detail_len,
                            "snapshot %s has an invalid status", s->id);
        }
        if (!is_token_cstr(s->retention, 31)) {
            return load_err(detail, detail_len,
                            "snapshot %s has an invalid retention", s->id);
        }
        if (s->unit_count > MAX_UNITS || s->pin_count > MAX_PINS) {
            return load_err(detail, detail_len,
                            "snapshot %s exceeds the unit/pin limit", s->id);
        }
        for (j = 0; j < s->unit_count; j++) {
            size_t un = strlen(s->units[j].unit);
            if (!match_lower_ident(s->units[j].unit, un, 64) ||
                !match_generation(s->units[j].generation,
                                  strlen(s->units[j].generation))) {
                return load_err(detail, detail_len,
                                "snapshot %s has an invalid unit mapping",
                                s->id);
            }
            for (k = 0; k < j; k++) {
                if (str_eq(s->units[k].unit, s->units[j].unit)) {
                    return load_err(detail, detail_len,
                                    "snapshot %s maps a unit twice", s->id);
                }
            }
        }
        for (j = 0; j < s->pin_count; j++) {
            if (!is_token_cstr(s->pins[j].source, 31) ||
                !match_sha64(s->pins[j].sha, strlen(s->pins[j].sha))) {
                return load_err(detail, detail_len,
                                "snapshot %s has an invalid pin", s->id);
            }
            for (k = 0; k < j; k++) {
                if (str_eq(s->pins[k].source, s->pins[j].source)) {
                    return load_err(detail, detail_len,
                                    "snapshot %s pins a source twice", s->id);
                }
            }
        }
        for (j = 0; j < reg->repo_count; j++) {
            if (str_eq(reg->repos[j].repo, s->repo)) {
                repo_found = 1;
                break;
            }
        }
        if (!repo_found) {
            return load_err(detail, detail_len,
                            "snapshot %s/%s names an unknown repo", s->repo,
                            s->id);
        }
        for (j = 0; j < i; j++) {
            if (str_eq(reg->snapshots[j].repo, s->repo) &&
                str_eq(reg->snapshots[j].id, s->id)) {
                return load_err(detail, detail_len, "duplicate snapshot %s/%s",
                                s->repo, s->id);
            }
        }
    }
    for (i = 0; i < reg->space_count; i++) {
        const ObjSpace *sp = &reg->spaces[i];
        int repo_found = 0;
        if (!match_lower_ident(sp->unit, strlen(sp->unit), 64) ||
            !is_token_cstr(sp->source, 31) ||
            !match_generation(sp->generation, strlen(sp->generation)) ||
            !match_sha64(sp->sha, strlen(sp->sha)) || sp->bytes <= 0) {
            return load_err(detail, detail_len, "space[%zu] is malformed", i);
        }
        for (j = 0; j < reg->repo_count; j++) {
            if (str_eq(reg->repos[j].repo, sp->repo)) {
                repo_found = 1;
                break;
            }
        }
        if (!repo_found) {
            return load_err(detail, detail_len,
                            "space[%zu] names an unknown repo", i);
        }
        for (j = 0; j < i; j++) {
            if (str_eq(reg->spaces[j].repo, sp->repo) &&
                str_eq(reg->spaces[j].unit, sp->unit) &&
                str_eq(reg->spaces[j].source, sp->source) &&
                str_eq(reg->spaces[j].generation, sp->generation)) {
                return load_err(detail, detail_len, "duplicate space[%zu]", i);
            }
        }
    }
    for (i = 0; i < reg->object_count; i++) {
        const ObjObject *o = &reg->objects[i];
        char tmp[R_OBJ];
        int repo_found = 0;
        if (classify_object(o->object, strlen(o->object), tmp, sizeof(tmp)) !=
            HOLO_OBJREF_OK) {
            return load_err(detail, detail_len, "object[%zu] has an invalid id",
                            i);
        }
        if (!is_token_cstr(o->kind, 31)) {
            return load_err(detail, detail_len, "object %s has an invalid kind",
                            o->object);
        }
        if (o->has_unit && !match_lower_ident(o->unit, strlen(o->unit), 64)) {
            return load_err(detail, detail_len, "object %s has an invalid unit",
                            o->object);
        }
        if (!o->has_unit && o->unit[0] != '\0') {
            return load_err(detail, detail_len,
                            "object %s has a unit string without has_unit",
                            o->object);
        }
        if (o->facet_count == 0 || o->facet_count > MAX_FACETS ||
            o->introduced_count > MAX_INTRODUCED ||
            o->annotation_count > MAX_ANNOTATIONS) {
            return load_err(detail, detail_len,
                            "object %s exceeds a limit or has no facets",
                            o->object);
        }
        for (j = 0; j < o->facet_count; j++) {
            const char *media = role_default_media(o->facets[j].role);
            if (media == NULL || !str_eq(o->facets[j].media, media)) {
                return load_err(detail, detail_len,
                                "object %s has an invalid facet declaration",
                                o->object);
            }
            for (k = 0; k < j; k++) {
                if (str_eq(o->facets[k].role, o->facets[j].role)) {
                    return load_err(detail, detail_len,
                                    "object %s declares a facet twice",
                                    o->object);
                }
            }
        }
        if (o->has_default) {
            if (role_default_media(o->default_facet) == NULL) {
                return load_err(detail, detail_len,
                                "object %s has an invalid default facet",
                                o->object);
            }
            for (j = 0; j < o->facet_count; j++) {
                if (str_eq(o->facets[j].role, o->default_facet)) {
                    break;
                }
            }
            if (j == o->facet_count) {
                return load_err(detail, detail_len,
                                "object %s default facet is not declared",
                                o->object);
            }
        }
        for (j = 0; j < o->introduced_count; j++) {
            size_t n = strlen(o->introduced[j]);
            if (is_mutable_pointer(o->introduced[j], n) ||
                is_cursor_prefix(o->introduced[j], n) ||
                !match_ident(o->introduced[j], n, 128)) {
                return load_err(detail, detail_len,
                                "object %s has an invalid introduced snapshot",
                                o->object);
            }
            for (k = 0; k < j; k++) {
                if (str_eq(o->introduced[k], o->introduced[j])) {
                    return load_err(detail, detail_len,
                                    "object %s lists an introduced snapshot twice",
                                    o->object);
                }
            }
        }
        for (j = 0; j < o->annotation_count; j++) {
            if (!is_token_cstr(o->annotations[j].key, 64) ||
                strlen(o->annotations[j].value) >= R_ANNOT_VAL ||
                !utf8_valid((const unsigned char *)o->annotations[j].value,
                            strlen(o->annotations[j].value))) {
                return load_err(detail, detail_len,
                                "object %s has an invalid annotation",
                                o->object);
            }
            for (k = 0; k < j; k++) {
                if (str_eq(o->annotations[k].key, o->annotations[j].key)) {
                    return load_err(detail, detail_len,
                                    "object %s repeats an annotation key",
                                    o->object);
                }
            }
        }
        if (o->promoted) {
            if (classify_repo(o->pf_repo, strlen(o->pf_repo), tmp,
                              sizeof(tmp)) != HOLO_OBJREF_OK ||
                classify_object(o->pf_object, strlen(o->pf_object), tmp,
                                sizeof(tmp)) != HOLO_OBJREF_OK ||
                role_default_media(o->pf_facet) == NULL ||
                is_mutable_pointer(o->pf_snapshot, strlen(o->pf_snapshot)) ||
                is_cursor_prefix(o->pf_snapshot, strlen(o->pf_snapshot)) ||
                !match_ident(o->pf_snapshot, strlen(o->pf_snapshot), 128)) {
                return load_err(detail, detail_len,
                                "object %s has an invalid promoted_from",
                                o->object);
            }
        }
        for (j = 0; j < reg->repo_count; j++) {
            if (str_eq(reg->repos[j].repo, o->repo)) {
                repo_found = 1;
                break;
            }
        }
        if (!repo_found) {
            return load_err(detail, detail_len,
                            "object %s/%s names an unknown repo", o->repo,
                            o->object);
        }
        for (j = 0; j < i; j++) {
            if (str_eq(reg->objects[j].repo, o->repo) &&
                str_eq(reg->objects[j].object, o->object)) {
                return load_err(detail, detail_len, "duplicate object %s/%s",
                                o->repo, o->object);
            }
        }
    }
    for (i = 0; i < reg->binding_count; i++) {
        const ObjBinding *b = &reg->bindings[i];
        const ObjObject *o = NULL;
        int facet_ok = 0;
        if (role_default_media(b->facet) == NULL) {
            return load_err(detail, detail_len, "binding[%zu] has a bad facet",
                            i);
        }
        for (j = 0; j < reg->object_count; j++) {
            if (str_eq(reg->objects[j].repo, b->repo) &&
                str_eq(reg->objects[j].object, b->object)) {
                o = &reg->objects[j];
                break;
            }
        }
        if (o == NULL) {
            return load_err(detail, detail_len,
                            "binding[%zu] names an unknown object", i);
        }
        for (j = 0; j < o->facet_count; j++) {
            if (str_eq(o->facets[j].role, b->facet)) {
                facet_ok = 1;
                break;
            }
        }
        if (!facet_ok) {
            return load_err(detail, detail_len,
                            "binding[%zu] names an undeclared facet", i);
        }
        if (o->has_unit) {
            if (!match_generation(b->generation, strlen(b->generation))) {
                return load_err(detail, detail_len,
                                "binding[%zu] has an invalid generation", i);
            }
        } else if (b->generation[0] != '\0') {
            return load_err(detail, detail_len,
                            "binding[%zu] of a unitless object has a generation",
                            i);
        }
        if (b->has_content) {
            if (!match_sha64(b->content_sha, strlen(b->content_sha)) ||
                b->content_bytes < 0) {
                return load_err(detail, detail_len,
                                "binding[%zu] has invalid content metadata", i);
            }
        } else if (b->content_sha[0] != '\0' || b->content_bytes != 0 ||
                   b->space_source[0] != '\0' || b->has_span) {
            return load_err(detail, detail_len,
                            "binding[%zu] is contentless but carries content fields",
                            i);
        }
        if (b->has_content) {
            if (role_is_text(b->facet)) {
                if (b->content_bytes <= 0) {
                    return load_err(detail, detail_len,
                                    "binding[%zu] has empty text content", i);
                }
                if (b->space_source[0] != '\0') {
                    if (!is_token_cstr(b->space_source, 31) || !b->has_span ||
                        b->span_start < 0 || b->span_start >= b->span_end) {
                        return load_err(detail, detail_len,
                                        "binding[%zu] has an invalid shared space",
                                        i);
                    }
                } else if (!b->has_span || b->span_start < 0 ||
                           b->span_start >= b->span_end) {
                    return load_err(detail, detail_len,
                                    "binding[%zu] has an invalid self span", i);
                }
            } else if (b->space_source[0] != '\0' || b->has_span) {
                return load_err(detail, detail_len,
                                "binding[%zu] is an image with a byte space", i);
            }
        }
        if (role_is_image(b->facet)) {
            if (b->width < 0 || b->height < 0 ||
                ((b->width == 0) != (b->height == 0))) {
                return load_err(detail, detail_len,
                                "binding[%zu] has invalid image dimensions", i);
            }
            if (b->precision[0] != '\0' &&
                !str_eq(b->precision, "block") && !str_eq(b->precision, "line") &&
                !str_eq(b->precision, "word") && !str_eq(b->precision, "char")) {
                return load_err(detail, detail_len,
                                "binding[%zu] has invalid precision", i);
            }
            if (b->has_content &&
                image_dims_ok(str_eq(b->facet, "page-image"), 1, b->width,
                              b->height, (size_t)b->content_bytes) != 0) {
                return load_err(detail, detail_len,
                                "binding[%zu] has inconsistent image bytes and "
                                "dimensions",
                                i);
            }
        }
        if (b->page < 0 || (!b->has_line_offset && b->line_offset != 0) ||
            (b->has_line_offset && b->line_offset < 0)) {
            return load_err(detail, detail_len,
                            "binding[%zu] has invalid mapping fields", i);
        }
        if ((b->doc[0] != '\0' &&
             !utf8_valid((const unsigned char *)b->doc, strlen(b->doc))) ||
            (b->region[0] != '\0' &&
             !utf8_valid((const unsigned char *)b->region,
                         strlen(b->region)))) {
            return load_err(detail, detail_len,
                            "binding[%zu] has invalid mapping text", i);
        }
        for (j = 0; j < i; j++) {
            if (str_eq(reg->bindings[j].repo, b->repo) &&
                str_eq(reg->bindings[j].object, b->object) &&
                str_eq(reg->bindings[j].facet, b->facet) &&
                str_eq(reg->bindings[j].generation, b->generation)) {
                return load_err(detail, detail_len, "duplicate binding[%zu]", i);
            }
        }
    }
    for (i = 0; i < reg->provenance_count; i++) {
        const ObjProv *p = &reg->provenance[i];
        if (!str_eq(p->kind, "promoted_from") ||
            role_default_media(p->from_facet) == NULL ||
            role_default_media(p->to_facet) == NULL ||
            !match_sha64(p->to_sha, strlen(p->to_sha)) ||
            !match_ident(p->from_object, strlen(p->from_object), 128) ||
            !match_ident(p->to_object, strlen(p->to_object), 128) ||
            !match_lower_ident(p->from_repo, strlen(p->from_repo), 64) ||
            !match_lower_ident(p->to_repo, strlen(p->to_repo), 64) ||
            !match_ident(p->snapshot, strlen(p->snapshot), 128)) {
            return load_err(detail, detail_len,
                            "provenance[%zu] is malformed", i);
        }
        if ((p->operation_ref[0] != '\0' &&
             (strlen(p->operation_ref) >= R_OPREF ||
              !utf8_valid((const unsigned char *)p->operation_ref,
                          strlen(p->operation_ref)))) ||
            (p->recorded_at[0] != '\0' &&
             (strlen(p->recorded_at) >= R_TIME ||
              !utf8_valid((const unsigned char *)p->recorded_at,
                          strlen(p->recorded_at)))) ||
            (p->recorded_by[0] != '\0' &&
             (strlen(p->recorded_by) >= R_OPER ||
              !utf8_valid((const unsigned char *)p->recorded_by,
                          strlen(p->recorded_by))))) {
            return load_err(detail, detail_len,
                            "provenance[%zu] has invalid metadata", i);
        }
        for (j = 0; j < i; j++) {
            if (str_eq(reg->provenance[j].kind, p->kind) &&
                str_eq(reg->provenance[j].from_repo, p->from_repo) &&
                str_eq(reg->provenance[j].from_object, p->from_object) &&
                str_eq(reg->provenance[j].from_facet, p->from_facet) &&
                str_eq(reg->provenance[j].to_repo, p->to_repo) &&
                str_eq(reg->provenance[j].to_object, p->to_object) &&
                str_eq(reg->provenance[j].to_facet, p->to_facet) &&
                str_eq(reg->provenance[j].snapshot, p->snapshot)) {
                return load_err(detail, detail_len,
                                "duplicate provenance[%zu]", i);
            }
        }
    }
    for (i = 0; i < reg->index_count; i++) {
        const ObjIndexEntry *e = &reg->index[i];
        if (!is_token_cstr(e->entry_id, 64) ||
            (!str_eq(e->route, "facet") && !str_eq(e->route, "node")) ||
            !match_ident(e->object, strlen(e->object), 128) ||
            role_default_media(e->facet) == NULL ||
            !match_ident(e->snapshot, strlen(e->snapshot), 128)) {
            return load_err(detail, detail_len, "index[%zu] is malformed", i);
        }
        if (e->unit[0] != '\0' &&
            !match_lower_ident(e->unit, strlen(e->unit), 64)) {
            return load_err(detail, detail_len, "index[%zu] has an invalid unit",
                            i);
        }
        if (e->space_key[0] == '\0' || e->start < 0 || e->start >= e->end ||
            !utf8_valid((const unsigned char *)e->needle, strlen(e->needle)) ||
            strlen(e->needle) >= R_NEEDLE) {
            return load_err(detail, detail_len, "index[%zu] is malformed", i);
        }
        for (j = 0; j < i; j++) {
            if (str_eq(reg->index[j].entry_id, e->entry_id)) {
                return load_err(detail, detail_len,
                                "duplicate index entry id %s", e->entry_id);
            }
        }
    }
    for (i = 0; i < reg->blob_count; i++) {
        const ObjBlob *bl = &reg->blobs[i];
        if (!match_sha64(bl->sha, strlen(bl->sha)) || bl->bytes < 0) {
            return load_err(detail, detail_len, "blob[%zu] is malformed", i);
        }
        for (j = 0; j < i; j++) {
            if (str_eq(reg->blobs[j].sha, bl->sha)) {
                return load_err(detail, detail_len, "duplicate blob[%zu]", i);
            }
        }
    }
    for (i = 0; i < reg->space_count; i++) {
        if (!manifest_blob_ok(reg, reg->spaces[i].sha, reg->spaces[i].bytes)) {
            return load_err(detail, detail_len,
                            "space[%zu] references a missing or mis-sized blob",
                            i);
        }
    }
    for (i = 0; i < reg->binding_count; i++) {
        if (reg->bindings[i].has_content &&
            !manifest_blob_ok(reg, reg->bindings[i].content_sha,
                              reg->bindings[i].content_bytes)) {
            return load_err(detail, detail_len,
                            "binding[%zu] references a missing or mis-sized blob",
                            i);
        }
    }
    return validate_refs_loaded(reg, detail, detail_len);
}

/* ------------------------------------------------------------------------- */
/* Registry load / rollback                                                  */
/* ------------------------------------------------------------------------- */
static int parse_manifest_arrays(HoloObjRefRegistry *reg,
                                 const HoloJsonValue *root, char *detail,
                                 size_t detail_len) {
    size_t i, j;
    const HoloJsonValue *arr;
    size_t count;

    /* repos */
    if (mj_has_array(root, "repos", &arr, &count) != 0) {
        return load_err(detail, detail_len, "repos is not an array");
    }
    for (i = 0; i < count; i++) {
        static const char *const keys[] = {"repo", "kind", "status", "mounted",
                                           "current", "fallback"};
        const HoloJsonValue *v = holo_json_at(arr, i);
        ObjRepo *r;
        if (array_room((void **)&reg->repos, &reg->repo_cap, reg->repo_count,
                       sizeof(ObjRepo)) != 0) {
            return load_err(detail, detail_len, "out of memory");
        }
        r = &reg->repos[reg->repo_count];
        memset(r, 0, sizeof(*r));
        if (!mj_only_keys(v, keys, 6) || holo_json_type(v) != HOLO_JSON_OBJECT ||
            mj_str(v, "repo", r->repo, sizeof(r->repo)) != 0 ||
            mj_str(v, "kind", r->kind, sizeof(r->kind)) != 0 ||
            mj_str(v, "status", r->status, sizeof(r->status)) != 0 ||
            mj_str(v, "mounted", r->mounted, sizeof(r->mounted)) != 0 ||
            mj_str(v, "current", r->current, sizeof(r->current)) != 0 ||
            mj_str(v, "fallback", r->fallback, sizeof(r->fallback)) != 0) {
            return load_err(detail, detail_len, "malformed repo[%zu]", i);
        }
        reg->repo_count++;
    }

    /* snapshots */
    if (mj_has_array(root, "snapshots", &arr, &count) != 0) {
        return load_err(detail, detail_len, "snapshots is not an array");
    }
    for (i = 0; i < count; i++) {
        static const char *const keys[] = {"repo", "id", "status", "retention",
                                           "units", "pins"};
        const HoloJsonValue *v = holo_json_at(arr, i);
        const HoloJsonValue *units;
        const HoloJsonValue *pins;
        size_t uc, pc;
        ObjSnapshot *s;
        if (array_room((void **)&reg->snapshots, &reg->snapshot_cap,
                       reg->snapshot_count, sizeof(ObjSnapshot)) != 0) {
            return load_err(detail, detail_len, "out of memory");
        }
        s = &reg->snapshots[reg->snapshot_count];
        memset(s, 0, sizeof(*s));
        if (!mj_only_keys(v, keys, 6) || holo_json_type(v) != HOLO_JSON_OBJECT ||
            mj_str(v, "repo", s->repo, sizeof(s->repo)) != 0 ||
            mj_str(v, "id", s->id, sizeof(s->id)) != 0 ||
            mj_str(v, "status", s->status, sizeof(s->status)) != 0 ||
            mj_str(v, "retention", s->retention, sizeof(s->retention)) != 0 ||
            mj_has_array(v, "units", &units, &uc) != 0 ||
            mj_has_array(v, "pins", &pins, &pc) != 0 || uc > MAX_UNITS ||
            pc > MAX_PINS) {
            return load_err(detail, detail_len, "malformed snapshot[%zu]", i);
        }
        for (j = 0; j < uc; j++) {
            static const char *const ukeys[] = {"unit", "generation"};
            const HoloJsonValue *uv = holo_json_at(units, j);
            if (!mj_only_keys(uv, ukeys, 2) ||
                mj_str(uv, "unit", s->units[j].unit,
                       sizeof(s->units[j].unit)) != 0 ||
                mj_str(uv, "generation", s->units[j].generation,
                       sizeof(s->units[j].generation)) != 0) {
                return load_err(detail, detail_len,
                                "malformed snapshot[%zu].units[%zu]", i, j);
            }
        }
        s->unit_count = uc;
        for (j = 0; j < pc; j++) {
            static const char *const pkeys[] = {"source", "sha256"};
            const HoloJsonValue *pv = holo_json_at(pins, j);
            if (!mj_only_keys(pv, pkeys, 2) ||
                mj_str(pv, "source", s->pins[j].source,
                       sizeof(s->pins[j].source)) != 0 ||
                mj_str(pv, "sha256", s->pins[j].sha,
                       sizeof(s->pins[j].sha)) != 0) {
                return load_err(detail, detail_len,
                                "malformed snapshot[%zu].pins[%zu]", i, j);
            }
        }
        s->pin_count = pc;
        if (s->status[0] == '\0') {
            copy_str(s->status, sizeof(s->status), "committed");
        }
        if (s->retention[0] == '\0') {
            copy_str(s->retention, sizeof(s->retention), "page-preserving");
        }
        reg->snapshot_count++;
    }

    /* spaces */
    if (mj_has_array(root, "spaces", &arr, &count) != 0) {
        return load_err(detail, detail_len, "spaces is not an array");
    }
    for (i = 0; i < count; i++) {
        static const char *const keys[] = {"repo", "unit",     "source",
                                           "generation", "sha256", "bytes"};
        const HoloJsonValue *v = holo_json_at(arr, i);
        ObjSpace *sp;
        if (array_room((void **)&reg->spaces, &reg->space_cap,
                       reg->space_count, sizeof(ObjSpace)) != 0) {
            return load_err(detail, detail_len, "out of memory");
        }
        sp = &reg->spaces[reg->space_count];
        memset(sp, 0, sizeof(*sp));
        if (!mj_only_keys(v, keys, 6) || holo_json_type(v) != HOLO_JSON_OBJECT ||
            mj_str(v, "repo", sp->repo, sizeof(sp->repo)) != 0 ||
            mj_str(v, "unit", sp->unit, sizeof(sp->unit)) != 0 ||
            mj_str(v, "source", sp->source, sizeof(sp->source)) != 0 ||
            mj_str(v, "generation", sp->generation, sizeof(sp->generation)) !=
                0 ||
            mj_str(v, "sha256", sp->sha, sizeof(sp->sha)) != 0 ||
            mj_int(v, "bytes", &sp->bytes, NULL) != 0) {
            return load_err(detail, detail_len, "malformed space[%zu]", i);
        }
        reg->space_count++;
    }

    /* objects */
    if (mj_has_array(root, "objects", &arr, &count) != 0) {
        return load_err(detail, detail_len, "objects is not an array");
    }
    for (i = 0; i < count; i++) {
        static const char *const keys[] = {
            "repo",       "object",      "kind",       "unit",
            "default_facet", "facets",   "introduced", "annotations",
            "promoted_from"};
        const HoloJsonValue *v = holo_json_at(arr, i);
        const HoloJsonValue *facets;
        const HoloJsonValue *intro;
        const HoloJsonValue *annots;
        const HoloJsonValue *pf;
        size_t fc, ic, ac;
        ObjObject *o;
        if (array_room((void **)&reg->objects, &reg->object_cap,
                       reg->object_count, sizeof(ObjObject)) != 0) {
            return load_err(detail, detail_len, "out of memory");
        }
        o = &reg->objects[reg->object_count];
        memset(o, 0, sizeof(*o));
        if (!mj_only_keys(v, keys, 9) || holo_json_type(v) != HOLO_JSON_OBJECT ||
            mj_str(v, "repo", o->repo, sizeof(o->repo)) != 0 ||
            mj_str(v, "object", o->object, sizeof(o->object)) != 0 ||
            mj_str(v, "kind", o->kind, sizeof(o->kind)) != 0 ||
            mj_str(v, "unit", o->unit, sizeof(o->unit)) != 0 ||
            mj_str(v, "default_facet", o->default_facet,
                   sizeof(o->default_facet)) != 0 ||
            mj_has_array(v, "facets", &facets, &fc) != 0 ||
            mj_has_array(v, "introduced", &intro, &ic) != 0 ||
            mj_has_array(v, "annotations", &annots, &ac) != 0 || fc > MAX_FACETS ||
            ic > MAX_INTRODUCED || ac > MAX_ANNOTATIONS) {
            return load_err(detail, detail_len, "malformed object[%zu]", i);
        }
        o->has_unit = o->unit[0] != '\0';
        o->has_default = o->default_facet[0] != '\0';
        for (j = 0; j < fc; j++) {
            static const char *const fkeys[] = {"role", "media"};
            const HoloJsonValue *fv = holo_json_at(facets, j);
            if (!mj_only_keys(fv, fkeys, 2) ||
                mj_str(fv, "role", o->facets[j].role,
                       sizeof(o->facets[j].role)) != 0 ||
                mj_str(fv, "media", o->facets[j].media,
                       sizeof(o->facets[j].media)) != 0) {
                return load_err(detail, detail_len,
                                "malformed object[%zu].facets[%zu]", i, j);
            }
        }
        o->facet_count = fc;
        for (j = 0; j < ic; j++) {
            const HoloJsonValue *iv = holo_json_at(intro, j);
            const char *s;
            size_t n = 0;
            if (iv == NULL || holo_json_type(iv) != HOLO_JSON_STRING) {
                return load_err(detail, detail_len,
                                "malformed object[%zu].introduced[%zu]", i, j);
            }
            s = holo_json_get_string(iv, &n);
            if (s == NULL || memchr(s, '\0', n) != NULL ||
                copy_n(o->introduced[j], sizeof(o->introduced[j]), s, n) != 0) {
                return load_err(detail, detail_len,
                                "malformed object[%zu].introduced[%zu]", i, j);
            }
        }
        o->introduced_count = ic;
        for (j = 0; j < ac; j++) {
            static const char *const akeys[] = {"key", "value"};
            const HoloJsonValue *av = holo_json_at(annots, j);
            if (!mj_only_keys(av, akeys, 2) ||
                mj_str(av, "key", o->annotations[j].key,
                       sizeof(o->annotations[j].key)) != 0 ||
                mj_str(av, "value", o->annotations[j].value,
                       sizeof(o->annotations[j].value)) != 0) {
                return load_err(detail, detail_len,
                                "malformed object[%zu].annotations[%zu]", i, j);
            }
        }
        o->annotation_count = ac;
        pf = holo_json_get(v, "promoted_from");
        if (pf != NULL && holo_json_type(pf) != HOLO_JSON_NULL) {
            static const char *const pkeys[] = {"repo", "object", "facet",
                                                "snapshot"};
            if (!mj_only_keys(pf, pkeys, 4) ||
                holo_json_type(pf) != HOLO_JSON_OBJECT ||
                mj_str(pf, "repo", o->pf_repo, sizeof(o->pf_repo)) != 0 ||
                mj_str(pf, "object", o->pf_object, sizeof(o->pf_object)) != 0 ||
                mj_str(pf, "facet", o->pf_facet, sizeof(o->pf_facet)) != 0 ||
                mj_str(pf, "snapshot", o->pf_snapshot,
                       sizeof(o->pf_snapshot)) != 0) {
                return load_err(detail, detail_len,
                                "malformed object[%zu].promoted_from", i);
            }
            o->promoted = 1;
        }
        reg->object_count++;
    }

    /* bindings */
    if (mj_has_array(root, "bindings", &arr, &count) != 0) {
        return load_err(detail, detail_len, "bindings is not an array");
    }
    for (i = 0; i < count; i++) {
        static const char *const keys[] = {
            "repo",       "object",     "facet",  "generation", "content_sha256",
            "bytes",      "space",      "span",   "width",      "height",
            "precision",  "page",       "doc",    "region",     "line_offset"};
        const HoloJsonValue *v = holo_json_at(arr, i);
        ObjBinding *b;
        if (array_room((void **)&reg->bindings, &reg->binding_cap,
                       reg->binding_count, sizeof(ObjBinding)) != 0) {
            return load_err(detail, detail_len, "out of memory");
        }
        b = &reg->bindings[reg->binding_count];
        memset(b, 0, sizeof(*b));
        b->line_offset = 0;
        if (!mj_only_keys(v, keys, 15) || holo_json_type(v) != HOLO_JSON_OBJECT ||
            mj_str(v, "repo", b->repo, sizeof(b->repo)) != 0 ||
            mj_str(v, "object", b->object, sizeof(b->object)) != 0 ||
            mj_str(v, "facet", b->facet, sizeof(b->facet)) != 0 ||
            mj_str(v, "generation", b->generation, sizeof(b->generation)) != 0 ||
            mj_str(v, "content_sha256", b->content_sha,
                   sizeof(b->content_sha)) != 0 ||
            mj_int(v, "bytes", &b->content_bytes, NULL) != 0 ||
            mj_str(v, "space", b->space_source, sizeof(b->space_source)) != 0 ||
            mj_pair(v, "span", &b->span_start, &b->span_end, &b->has_span) != 0 ||
            mj_int(v, "width", &b->width, NULL) != 0 ||
            mj_int(v, "height", &b->height, NULL) != 0 ||
            mj_str(v, "precision", b->precision, sizeof(b->precision)) != 0 ||
            mj_int(v, "page", &b->page, NULL) != 0 ||
            mj_str(v, "doc", b->doc, sizeof(b->doc)) != 0 ||
            mj_str(v, "region", b->region, sizeof(b->region)) != 0 ||
            mj_int(v, "line_offset", &b->line_offset, &b->has_line_offset) != 0) {
            return load_err(detail, detail_len, "malformed binding[%zu]", i);
        }
        b->has_content = b->content_sha[0] != '\0';
        reg->binding_count++;
    }

    /* provenance */
    if (mj_has_array(root, "provenance", &arr, &count) != 0) {
        return load_err(detail, detail_len, "provenance is not an array");
    }
    for (i = 0; i < count; i++) {
        static const char *const keys[] = {
            "kind",       "from_repo", "from_object", "from_facet",
            "to_repo",    "to_object", "to_facet",    "snapshot",
            "to_content_sha256", "operation_ref", "recorded_at",
            "recorded_by"};
        const HoloJsonValue *v = holo_json_at(arr, i);
        ObjProv *p;
        if (array_room((void **)&reg->provenance, &reg->provenance_cap,
                       reg->provenance_count, sizeof(ObjProv)) != 0) {
            return load_err(detail, detail_len, "out of memory");
        }
        p = &reg->provenance[reg->provenance_count];
        memset(p, 0, sizeof(*p));
        if (!mj_only_keys(v, keys, 12) || holo_json_type(v) != HOLO_JSON_OBJECT ||
            mj_str(v, "kind", p->kind, sizeof(p->kind)) != 0 ||
            mj_str(v, "from_repo", p->from_repo, sizeof(p->from_repo)) != 0 ||
            mj_str(v, "from_object", p->from_object,
                   sizeof(p->from_object)) != 0 ||
            mj_str(v, "from_facet", p->from_facet, sizeof(p->from_facet)) != 0 ||
            mj_str(v, "to_repo", p->to_repo, sizeof(p->to_repo)) != 0 ||
            mj_str(v, "to_object", p->to_object, sizeof(p->to_object)) != 0 ||
            mj_str(v, "to_facet", p->to_facet, sizeof(p->to_facet)) != 0 ||
            mj_str(v, "snapshot", p->snapshot, sizeof(p->snapshot)) != 0 ||
            mj_str(v, "to_content_sha256", p->to_sha, sizeof(p->to_sha)) != 0 ||
            mj_str(v, "operation_ref", p->operation_ref,
                   sizeof(p->operation_ref)) != 0 ||
            mj_str(v, "recorded_at", p->recorded_at,
                   sizeof(p->recorded_at)) != 0 ||
            mj_str(v, "recorded_by", p->recorded_by,
                   sizeof(p->recorded_by)) != 0) {
            return load_err(detail, detail_len, "malformed provenance[%zu]", i);
        }
        reg->provenance_count++;
    }

    /* index */
    if (mj_has_array(root, "index", &arr, &count) != 0) {
        return load_err(detail, detail_len, "index is not an array");
    }
    for (i = 0; i < count; i++) {
        static const char *const keys[] = {
            "entry_id", "route",      "repo",     "object", "facet",
            "needle",   "snapshot",   "unit",     "space_key", "start",
            "end"};
        const HoloJsonValue *v = holo_json_at(arr, i);
        ObjIndexEntry *e;
        if (array_room((void **)&reg->index, &reg->index_cap, reg->index_count,
                       sizeof(ObjIndexEntry)) != 0) {
            return load_err(detail, detail_len, "out of memory");
        }
        e = &reg->index[reg->index_count];
        memset(e, 0, sizeof(*e));
        if (!mj_only_keys(v, keys, 11) || holo_json_type(v) != HOLO_JSON_OBJECT ||
            mj_str(v, "entry_id", e->entry_id, sizeof(e->entry_id)) != 0 ||
            mj_str(v, "route", e->route, sizeof(e->route)) != 0 ||
            mj_str(v, "repo", e->repo, sizeof(e->repo)) != 0 ||
            mj_str(v, "object", e->object, sizeof(e->object)) != 0 ||
            mj_str(v, "facet", e->facet, sizeof(e->facet)) != 0 ||
            mj_str(v, "needle", e->needle, sizeof(e->needle)) != 0 ||
            mj_str(v, "snapshot", e->snapshot, sizeof(e->snapshot)) != 0 ||
            mj_str(v, "unit", e->unit, sizeof(e->unit)) != 0 ||
            mj_str(v, "space_key", e->space_key, sizeof(e->space_key)) != 0 ||
            mj_int(v, "start", &e->start, NULL) != 0 ||
            mj_int(v, "end", &e->end, NULL) != 0) {
            return load_err(detail, detail_len, "malformed index[%zu]", i);
        }
        reg->index_count++;
    }

    /* blobs */
    if (mj_has_array(root, "blobs", &arr, &count) != 0) {
        return load_err(detail, detail_len, "blobs is not an array");
    }
    for (i = 0; i < count; i++) {
        static const char *const keys[] = {"sha256", "bytes", "stored_copies"};
        const HoloJsonValue *v = holo_json_at(arr, i);
        ObjBlob *bl;
        long long copies = 0;
        if (array_room((void **)&reg->blobs, &reg->blob_cap, reg->blob_count,
                       sizeof(ObjBlob)) != 0) {
            return load_err(detail, detail_len, "out of memory");
        }
        bl = &reg->blobs[reg->blob_count];
        memset(bl, 0, sizeof(*bl));
        if (!mj_only_keys(v, keys, 3) || holo_json_type(v) != HOLO_JSON_OBJECT ||
            mj_str(v, "sha256", bl->sha, sizeof(bl->sha)) != 0 ||
            mj_int(v, "bytes", &bl->bytes, NULL) != 0 ||
            mj_int(v, "stored_copies", &copies, NULL) != 0 || copies != 1) {
            return load_err(detail, detail_len, "malformed blob[%zu]", i);
        }
        reg->blob_count++;
    }
    return 0;
}

/* Verifies every manifest blob against blobs.chunk.  Used by open and after
 * writes when the handle is reloaded from disk. */
static int verify_manifest_blobs(const HoloObjRefRegistry *reg, char *detail,
                                 size_t detail_len) {
    size_t i;
    for (i = 0; i < reg->blob_count; i++) {
        unsigned char *data = NULL;
        size_t len = 0;
        char ebuf[256];
        if (blob_read_raw(reg, reg->blobs[i].sha, &data, &len, ebuf,
                          sizeof(ebuf)) != 0) {
            return load_err(detail, detail_len, "%s", ebuf);
        }
        if (reg->blobs[i].bytes < 0 ||
            (unsigned long long)len != (unsigned long long)reg->blobs[i].bytes) {
            free(data);
            return load_err(detail, detail_len,
                            "blob %s length disagrees with the manifest",
                            reg->blobs[i].sha);
        }
        free(data);
    }
    return 0;
}

/* Parses and validates manifest bytes into `reg` (arrays are reset first).
 * `committed_blobs` becomes blob_count on success.  `verify_blobs` is 0 only
 * for rollback, where the chunk may already contain an orphan blob but every
 * old blob is still present.  Not for use by callers directly. */
static HoloObjRefError registry_load_bytes(HoloObjRefRegistry *reg,
                                           const char *bytes, size_t len,
                                           int verify_blobs, char *error,
                                           size_t error_len) {
    char detail[256] = {0};
    char jerr[160] = {0};
    HoloJson *doc;
    const HoloJsonValue *root;
    const char *fmt = NULL;
    size_t fmt_len = 0;
    HoloObjRefError err;

    registry_reset_arrays(reg);
    doc = holo_json_parse(bytes, len, jerr, sizeof(jerr));
    if (doc == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                        "registry.json is not valid JSON: %s", jerr);
    }
    root = holo_json_root(doc);
    if (root == NULL || holo_json_type(root) != HOLO_JSON_OBJECT) {
        holo_json_free(doc);
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                        "registry.json root is not an object");
    }
    {
        static const char *const keys[] = {"format",    "repos",   "snapshots",
                                           "spaces",    "objects", "bindings",
                                           "provenance", "index",  "blobs"};
        if (!mj_only_keys(root, keys, 9)) {
            holo_json_free(doc);
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                            "registry.json has unknown top-level fields");
        }
    }
    {
        const HoloJsonValue *fv = holo_json_get(root, "format");
        if (fv == NULL || holo_json_type(fv) != HOLO_JSON_STRING) {
            holo_json_free(doc);
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                            "registry.json has no format string");
        }
        fmt = holo_json_get_string(fv, &fmt_len);
        if (fmt == NULL || memchr(fmt, '\0', fmt_len) != NULL) {
            holo_json_free(doc);
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                            "registry.json has an invalid format string");
        }
        if (!mem_eq(fmt, fmt_len, HOLO_OBJREF_REGISTRY_FORMAT)) {
            char actual[80];
            size_t n = fmt_len < sizeof(actual) - 1 ? fmt_len : sizeof(actual) - 1;
            memcpy(actual, fmt, n);
            actual[n] = '\0';
            holo_json_free(doc);
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN,
                            "unsupported object-registry format '%s' (want %s)",
                            actual, HOLO_OBJREF_REGISTRY_FORMAT);
        }
    }
    if (parse_manifest_arrays(reg, root, detail, sizeof(detail)) != 0) {
        holo_json_free(doc);
        err = fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                       "registry.json: %s", detail);
        registry_reset_arrays(reg);
        return err;
    }
    holo_json_free(doc);
    if (validate_loaded(reg, detail, sizeof(detail)) != 0) {
        err = fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                       "registry.json: %s", detail);
        registry_reset_arrays(reg);
        return err;
    }
    if (verify_blobs && verify_manifest_blobs(reg, detail, sizeof(detail)) != 0) {
        err = fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                       "blobs.chunk: %s", detail);
        registry_reset_arrays(reg);
        return err;
    }
    reg->committed_blobs = reg->blob_count;
    return HOLO_OBJREF_OK;
}

static void registry_rollback(HoloObjRefRegistry *reg) {
    char ebuf[256];
    if (reg->last_manifest == NULL) {
        return;
    }
    /* Old state: last committed manifest bytes.  The chunk still holds every
     * previously referenced blob, so no blob verification is needed here. */
    (void)registry_load_bytes(reg, reg->last_manifest, reg->last_manifest_len,
                              0, ebuf, sizeof(ebuf));
}

/* ------------------------------------------------------------------------- */
/* Lookup helpers                                                            */
/* ------------------------------------------------------------------------- */
static ObjRepo *find_repo(HoloObjRefRegistry *reg, const char *repo) {
    size_t i;
    for (i = 0; i < reg->repo_count; i++) {
        if (str_eq(reg->repos[i].repo, repo)) {
            return &reg->repos[i];
        }
    }
    return NULL;
}

static const ObjRepo *find_repo_c(const HoloObjRefRegistry *reg,
                                  const char *repo) {
    size_t i;
    for (i = 0; i < reg->repo_count; i++) {
        if (str_eq(reg->repos[i].repo, repo)) {
            return &reg->repos[i];
        }
    }
    return NULL;
}

static ObjSnapshot *find_snapshot(HoloObjRefRegistry *reg, const char *repo,
                                  const char *id) {
    size_t i;
    for (i = 0; i < reg->snapshot_count; i++) {
        if (str_eq(reg->snapshots[i].repo, repo) &&
            str_eq(reg->snapshots[i].id, id)) {
            return &reg->snapshots[i];
        }
    }
    return NULL;
}

static const ObjSnapshot *find_snapshot_c(const HoloObjRefRegistry *reg,
                                          const char *repo, const char *id) {
    size_t i;
    for (i = 0; i < reg->snapshot_count; i++) {
        if (str_eq(reg->snapshots[i].repo, repo) &&
            str_eq(reg->snapshots[i].id, id)) {
            return &reg->snapshots[i];
        }
    }
    return NULL;
}

static const ObjUnit *find_unit(const ObjSnapshot *s, const char *unit) {
    size_t i;
    for (i = 0; i < s->unit_count; i++) {
        if (str_eq(s->units[i].unit, unit)) {
            return &s->units[i];
        }
    }
    return NULL;
}

static const ObjPin *find_pin(const ObjSnapshot *s, const char *source) {
    size_t i;
    for (i = 0; i < s->pin_count; i++) {
        if (str_eq(s->pins[i].source, source)) {
            return &s->pins[i];
        }
    }
    return NULL;
}

static const ObjSpace *find_space_c(const HoloObjRefRegistry *reg,
                                    const char *repo, const char *unit,
                                    const char *source, const char *generation) {
    size_t i;
    for (i = 0; i < reg->space_count; i++) {
        if (str_eq(reg->spaces[i].repo, repo) &&
            str_eq(reg->spaces[i].unit, unit) &&
            str_eq(reg->spaces[i].source, source) &&
            str_eq(reg->spaces[i].generation, generation)) {
            return &reg->spaces[i];
        }
    }
    return NULL;
}

static ObjSpace *find_space(HoloObjRefRegistry *reg, const char *repo,
                            const char *unit, const char *source,
                            const char *generation) {
    size_t i;
    for (i = 0; i < reg->space_count; i++) {
        if (str_eq(reg->spaces[i].repo, repo) &&
            str_eq(reg->spaces[i].unit, unit) &&
            str_eq(reg->spaces[i].source, source) &&
            str_eq(reg->spaces[i].generation, generation)) {
            return &reg->spaces[i];
        }
    }
    return NULL;
}

static ObjObject *find_object(HoloObjRefRegistry *reg, const char *repo,
                              const char *object) {
    size_t i;
    for (i = 0; i < reg->object_count; i++) {
        if (str_eq(reg->objects[i].repo, repo) &&
            str_eq(reg->objects[i].object, object)) {
            return &reg->objects[i];
        }
    }
    return NULL;
}

static const ObjObject *find_object_c(const HoloObjRefRegistry *reg,
                                      const char *repo, const char *object) {
    size_t i;
    for (i = 0; i < reg->object_count; i++) {
        if (str_eq(reg->objects[i].repo, repo) &&
            str_eq(reg->objects[i].object, object)) {
            return &reg->objects[i];
        }
    }
    return NULL;
}

static ObjBinding *find_binding(HoloObjRefRegistry *reg, const char *repo,
                                const char *object, const char *facet,
                                const char *generation) {
    size_t i;
    for (i = 0; i < reg->binding_count; i++) {
        if (str_eq(reg->bindings[i].repo, repo) &&
            str_eq(reg->bindings[i].object, object) &&
            str_eq(reg->bindings[i].facet, facet) &&
            str_eq(reg->bindings[i].generation, generation)) {
            return &reg->bindings[i];
        }
    }
    return NULL;
}

static const ObjBinding *find_binding_c(const HoloObjRefRegistry *reg,
                                        const char *repo, const char *object,
                                        const char *facet,
                                        const char *generation) {
    size_t i;
    for (i = 0; i < reg->binding_count; i++) {
        if (str_eq(reg->bindings[i].repo, repo) &&
            str_eq(reg->bindings[i].object, object) &&
            str_eq(reg->bindings[i].facet, facet) &&
            str_eq(reg->bindings[i].generation, generation)) {
            return &reg->bindings[i];
        }
    }
    return NULL;
}

static int object_has_facet(const ObjObject *o, const char *role) {
    size_t i;
    for (i = 0; i < o->facet_count; i++) {
        if (str_eq(o->facets[i].role, role)) {
            return 1;
        }
    }
    return 0;
}

static int object_has_introduced(const ObjObject *o, const char *snapshot) {
    size_t i;
    for (i = 0; i < o->introduced_count; i++) {
        if (str_eq(o->introduced[i], snapshot)) {
            return 1;
        }
    }
    return 0;
}

static int object_has_binding_for_generation(const HoloObjRefRegistry *reg,
                                             const ObjObject *o,
                                             const char *generation) {
    size_t i;
    for (i = 0; i < reg->binding_count; i++) {
        if (str_eq(reg->bindings[i].repo, o->repo) &&
            str_eq(reg->bindings[i].object, o->object) &&
            str_eq(reg->bindings[i].generation, generation)) {
            return 1;
        }
    }
    return 0;
}

/* Object membership in a stored snapshot, mirroring the resolver: explicit
 * `introduced` list first; otherwise a unit-owned object is a member when the
 * snapshot maps its unit to a generation with a binding, and a unitless
 * object is a member of every snapshot in its repo.  `gen_out` receives the
 * generation whose binding represents the object in this snapshot. */
static int loaded_in_snapshot(const HoloObjRefRegistry *reg,
                              const ObjObject *o, const ObjSnapshot *snap,
                              const char **gen_out) {
    const ObjUnit *u;
    const char *gen = "";
    if (o->introduced_count > 0) {
        if (!object_has_introduced(o, snap->id)) {
            return 0;
        }
    }
    if (o->has_unit) {
        u = find_unit(snap, o->unit);
        if (u == NULL) {
            return 0;
        }
        gen = u->generation;
        if (o->introduced_count == 0 &&
            !object_has_binding_for_generation(reg, o, gen)) {
            return 0;
        }
    }
    if (gen_out != NULL) {
        *gen_out = gen;
    }
    return 1;
}

/* Cross-record checks run on every load (open, rollback and the pre-commit
 * candidate-manifest check):
 *   - every explicit `introduced` snapshot exists and gives the object a real
 *     representation at the generation the snapshot maps its unit to (F4:
 *     membership is never vacuous);
 *   - every provenance edge still points at the promoted node, its source
 *     facet, a registered snapshot, and the pinned source content digest
 *     (K1 §7.1);
 *   - every index entry still points at a registered text facet in the named
 *     snapshot/version whose binding span and logical space key reproduce the
 *     entry's logical range and space (K1 §4.4 / §10.3: ghost or dangling
 *     entries are corruption, not silent hits). */
static int validate_refs_loaded(const HoloObjRefRegistry *reg, char *detail,
                                size_t detail_len) {
    size_t i, j;
    for (i = 0; i < reg->object_count; i++) {
        const ObjObject *o = &reg->objects[i];
        for (j = 0; j < o->introduced_count; j++) {
            const ObjSnapshot *sn = find_snapshot_c(reg, o->repo,
                                                    o->introduced[j]);
            if (sn == NULL) {
                return load_err(detail, detail_len,
                                "object %s introduces unknown snapshot %s",
                                o->object, o->introduced[j]);
            }
            if (o->has_unit) {
                const ObjUnit *u = find_unit(sn, o->unit);
                if (u == NULL ||
                    !object_has_binding_for_generation(reg, o,
                                                       u->generation)) {
                    return load_err(detail, detail_len,
                                    "object %s is introduced in snapshot %s "
                                    "without a representation in %s@%s",
                                    o->object, sn->id, o->unit,
                                    u != NULL ? u->generation : "?");
                }
            } else if (!object_has_binding_for_generation(reg, o, "")) {
                return load_err(detail, detail_len,
                                "unitless object %s has no representation",
                                o->object);
            }
        }
        if (o->promoted) {
            int found_edge = 0;
            for (j = 0; j < reg->provenance_count; j++) {
                const ObjProv *p = &reg->provenance[j];
                if (str_eq(p->kind, "promoted_from") &&
                    str_eq(p->from_repo, o->repo) &&
                    str_eq(p->from_object, o->object) &&
                    str_eq(p->from_facet, o->pf_facet) &&
                    str_eq(p->to_repo, o->pf_repo) &&
                    str_eq(p->to_object, o->pf_object) &&
                    str_eq(p->snapshot, o->pf_snapshot)) {
                    found_edge = 1;
                    break;
                }
            }
            if (!found_edge) {
                return load_err(detail, detail_len,
                                "promoted node %s has no promoted_from "
                                "provenance edge",
                                o->object);
            }
        }
    }
    for (i = 0; i < reg->provenance_count; i++) {
        const ObjProv *p = &reg->provenance[i];
        const ObjObject *from;
        const ObjObject *to;
        const ObjSnapshot *snap;
        const ObjBinding *tb;
        const ObjBinding *fb;
        const char *gen = NULL;
        const char *fgen = NULL;
        if (!str_eq(p->from_repo, p->to_repo)) {
            return load_err(detail, detail_len,
                            "provenance[%zu] crosses repos", i);
        }
        from = find_object_c(reg, p->from_repo, p->from_object);
        to = find_object_c(reg, p->to_repo, p->to_object);
        snap = find_snapshot_c(reg, p->to_repo, p->snapshot);
        if (from == NULL || to == NULL || snap == NULL) {
            return load_err(detail, detail_len,
                            "provenance[%zu] references an unknown object or "
                            "snapshot",
                            i);
        }
        if (!object_has_facet(from, p->from_facet) ||
            !object_has_facet(to, p->to_facet) || !from->promoted ||
            !str_eq(from->pf_repo, p->from_repo) ||
            !str_eq(from->pf_object, p->to_object) ||
            !str_eq(from->pf_facet, p->from_facet) ||
            !str_eq(from->pf_snapshot, p->snapshot)) {
            return load_err(detail, detail_len,
                            "provenance[%zu] disagrees with the promoted node",
                            i);
        }
        if (!loaded_in_snapshot(reg, to, snap, &gen) ||
            !loaded_in_snapshot(reg, from, snap, &fgen) ||
            !str_eq(gen, fgen)) {
            return load_err(detail, detail_len,
                            "provenance[%zu] endpoints are not both in "
                            "snapshot %s",
                            i, snap->id);
        }
        tb = find_binding_c(reg, p->to_repo, p->to_object, p->to_facet, gen);
        fb = find_binding_c(reg, p->from_repo, p->from_object, p->from_facet,
                            gen);
        if (tb == NULL || !tb->has_content || fb == NULL || !fb->has_content ||
            !str_eq(tb->content_sha, p->to_sha) ||
            !str_eq(fb->content_sha, p->to_sha) ||
            tb->content_bytes != fb->content_bytes) {
            return load_err(detail, detail_len,
                            "provenance[%zu] content pin does not match the "
                            "source representation",
                            i);
        }
    }
    for (i = 0; i < reg->index_count; i++) {
        const ObjIndexEntry *e = &reg->index[i];
        const ObjRepo *repo;
        const ObjObject *o;
        const ObjSnapshot *snap;
        const ObjBinding *b;
        const ObjSpace *space;
        const char *gen = NULL;
        char expect_key[R_SPACEKEY];
        if (!role_is_text(e->facet)) {
            return load_err(detail, detail_len,
                            "index[%zu] targets a non-text facet", i);
        }
        repo = find_repo_c(reg, e->repo);
        o = find_object_c(reg, e->repo, e->object);
        snap = find_snapshot_c(reg, e->repo, e->snapshot);
        if (repo == NULL || o == NULL || snap == NULL ||
            !object_has_facet(o, e->facet)) {
            return load_err(detail, detail_len,
                            "index[%zu] references an unknown repo, object, "
                            "facet or snapshot",
                            i);
        }
        if (!loaded_in_snapshot(reg, o, snap, &gen)) {
            return load_err(detail, detail_len,
                            "index[%zu] target object %s is not in snapshot %s",
                            i, o->object, snap->id);
        }
        if (str_eq(e->route, "node") && !o->promoted) {
            return load_err(detail, detail_len,
                            "index[%zu] route node targets non-promoted object "
                            "%s",
                            i, o->object);
        }
        if (!str_eq(e->unit, o->has_unit ? o->unit : "")) {
            return load_err(detail, detail_len,
                            "index[%zu] unit does not match object %s", i,
                            o->object);
        }
        b = find_binding_c(reg, e->repo, e->object, e->facet, gen);
        if (b == NULL || !b->has_content || !b->has_span) {
            return load_err(detail, detail_len,
                            "index[%zu] target facet has no bound representation",
                            i);
        }
        if (e->start < b->span_start || e->end > b->span_end) {
            return load_err(detail, detail_len,
                            "index[%zu] range [%lld,%lld) is outside the target "
                            "span [%lld,%lld)",
                            i, e->start, e->end, b->span_start, b->span_end);
        }
        if (b->space_source[0] != '\0') {
            space = find_space_c(reg, e->repo, e->unit, b->space_source, gen);
            if (space == NULL || b->span_end > space->bytes) {
                return load_err(detail, detail_len,
                                "index[%zu] logical space %s is missing or too "
                                "small",
                                i, b->space_source);
            }
            snprintf(expect_key, sizeof(expect_key), "%s", b->space_source);
        } else {
            snprintf(expect_key, sizeof(expect_key), "self:%s/%s", o->object,
                     e->facet);
        }
        if (!str_eq(e->space_key, expect_key)) {
            return load_err(detail, detail_len,
                            "index[%zu] space_key %s does not match the target "
                            "(%s)",
                            i, e->space_key, expect_key);
        }
    }
    return 0;
}

static int blob_index(const HoloObjRefRegistry *reg, const char *sha) {
    size_t i;
    for (i = 0; i < reg->blob_count; i++) {
        if (str_eq(reg->blobs[i].sha, sha)) {
            return (int)i;
        }
    }
    return -1;
}

static int provenance_has(const HoloObjRefRegistry *reg, const char *kind,
                          const char *from_repo, const char *from_object,
                          const char *from_facet, const char *to_repo,
                          const char *to_object, const char *to_facet,
                          const char *snapshot) {
    size_t i;
    for (i = 0; i < reg->provenance_count; i++) {
        const ObjProv *p = &reg->provenance[i];
        if (str_eq(p->kind, kind) && str_eq(p->from_repo, from_repo) &&
            str_eq(p->from_object, from_object) &&
            str_eq(p->from_facet, from_facet) && str_eq(p->to_repo, to_repo) &&
            str_eq(p->to_object, to_object) && str_eq(p->to_facet, to_facet) &&
            str_eq(p->snapshot, snapshot)) {
            return 1;
        }
    }
    return 0;
}

static ObjProv *find_prov(HoloObjRefRegistry *reg, const char *kind,
                          const char *from_repo, const char *from_object,
                          const char *from_facet, const char *to_repo,
                          const char *to_object, const char *to_facet,
                          const char *snapshot) {
    size_t i;
    for (i = 0; i < reg->provenance_count; i++) {
        ObjProv *p = &reg->provenance[i];
        if (str_eq(p->kind, kind) && str_eq(p->from_repo, from_repo) &&
            str_eq(p->from_object, from_object) &&
            str_eq(p->from_facet, from_facet) && str_eq(p->to_repo, to_repo) &&
            str_eq(p->to_object, to_object) && str_eq(p->to_facet, to_facet) &&
            str_eq(p->snapshot, snapshot)) {
            return p;
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Pending blobs, chunk rewrite, commit                                      */
/* ------------------------------------------------------------------------- */
typedef struct {
    char sha[R_SHA];
    const unsigned char *data;
    size_t len;
} PendingBlob;

typedef struct {
    PendingBlob *items;
    size_t count;
    size_t cap;
} PendingSet;

static void pending_free(PendingSet *pending) {
    free(pending->items);
    pending->items = NULL;
    pending->count = pending->cap = 0;
}

/* Adds content to the blob table if the digest is new; otherwise dedups it
 * (no new blob, no copy).  New blobs are appended to reg->blobs and listed in
 * `pending` in the same order, so [committed_blobs, blob_count) are exactly
 * the pending ones. */
static HoloObjRefError pending_add(HoloObjRefRegistry *reg, PendingSet *pending,
                                   const char *sha,
                                   const unsigned char *data, size_t len) {
    if (blob_index(reg, sha) >= 0) {
        return HOLO_OBJREF_OK;
    }
    if (len > 0 && data == NULL) {
        return HOLO_OBJREF_ERR_INVALID_ARGUMENT;
    }
    if (array_room((void **)&reg->blobs, &reg->blob_cap, reg->blob_count,
                   sizeof(ObjBlob)) != 0 ||
        array_room((void **)&pending->items, &pending->cap, pending->count,
                   sizeof(PendingBlob)) != 0) {
        return HOLO_OBJREF_ERR_OUT_OF_MEMORY;
    }
    memset(&reg->blobs[reg->blob_count], 0, sizeof(ObjBlob));
    copy_str(reg->blobs[reg->blob_count].sha, R_SHA, sha);
    reg->blobs[reg->blob_count].bytes = (long long)len;
    reg->blob_count++;
    memset(&pending->items[pending->count], 0, sizeof(PendingBlob));
    copy_str(pending->items[pending->count].sha, R_SHA, sha);
    pending->items[pending->count].data = data;
    pending->items[pending->count].len = len;
    pending->count++;
    return HOLO_OBJREF_OK;
}

/* Rewrites blobs.chunk with every committed blob plus the pending new blobs.
 * Writes to blobs.chunk.tmp and atomically replaces the chunk.  On failure the
 * old chunk (and every old blob) is intact; the caller rolls back the
 * in-memory state and the manifest is untouched. */
static HoloObjRefError write_blob_chunk(HoloObjRefRegistry *reg,
                                        const PendingSet *pending, char *error,
                                        size_t error_len) {
    char chunk_path[R_PATH];
    char tmp_path[R_PATH];
    char ebuf[256];
    HoloChunkEntry *entries = NULL;
    char(*names)[80] = NULL;
    unsigned char **old_data = NULL;
    size_t count = reg->blob_count;
    size_t old = reg->committed_blobs;
    size_t i;
    HoloObjRefError err = HOLO_OBJREF_OK;

    if (count == 0 || old > count || pending->count != count - old) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                        "internal blob table inconsistency");
    }
    if (join_path(chunk_path, sizeof(chunk_path), reg->dir,
                  HOLO_OBJREF_BLOB_CHUNK) != 0 ||
        join_path(tmp_path, sizeof(tmp_path), reg->dir,
                  HOLO_OBJREF_CHUNK_TMP) != 0) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                        "registry path is too long");
    }
    entries = (HoloChunkEntry *)calloc(count, sizeof(HoloChunkEntry));
    names = (char(*)[80])calloc(count, 80);
    old_data = (unsigned char **)calloc(count, sizeof(unsigned char *));
    if (entries == NULL || names == NULL || old_data == NULL) {
        err = fail_msg(error, error_len, HOLO_OBJREF_ERR_OUT_OF_MEMORY,
                       "out of memory preparing blob chunk");
        goto cleanup;
    }
    for (i = 0; i < count; i++) {
        snprintf(names[i], 80, "blobs/%s", reg->blobs[i].sha);
        entries[i].path = names[i];
    }
    for (i = 0; i < old; i++) {
        size_t len = 0;
        if (blob_read_raw(reg, reg->blobs[i].sha, &old_data[i], &len, ebuf,
                          sizeof(ebuf)) != 0) {
            err = fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                           "existing content %s is unavailable: %s",
                           reg->blobs[i].sha, ebuf);
            goto cleanup;
        }
        if ((unsigned long long)len !=
            (unsigned long long)reg->blobs[i].bytes) {
            err = fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                           "existing content %s has the wrong length",
                           reg->blobs[i].sha);
            goto cleanup;
        }
        entries[i].data = old_data[i];
        entries[i].len = len;
    }
    for (i = old; i < count; i++) {
        const PendingBlob *p = &pending->items[i - old];
        if (!str_eq(p->sha, reg->blobs[i].sha) ||
            (unsigned long long)p->len !=
                (unsigned long long)reg->blobs[i].bytes ||
            (p->len > 0 && p->data == NULL)) {
            err = fail_msg(error, error_len, HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                           "internal pending blob inconsistency");
            goto cleanup;
        }
        entries[i].data = p->data;
        entries[i].len = p->len;
    }
    if (holo_chunk_write(tmp_path, entries, count, ebuf, sizeof(ebuf)) != 0) {
        err = fail_msg(error, error_len, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                       "cannot write content chunk: %s", ebuf);
        goto cleanup;
    }
    if (holo_file_replace_atomic(tmp_path, chunk_path, ebuf, sizeof(ebuf)) !=
        0) {
        holo_remove(tmp_path);
        err = fail_msg(error, error_len, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                       "cannot replace content chunk: %s", ebuf);
        goto cleanup;
    }
    err = HOLO_OBJREF_OK;

cleanup:
    if (old_data != NULL) {
        for (i = 0; i < old; i++) {
            free(old_data[i]);
        }
    }
    free(old_data);
    free(names);
    free(entries);
    return err;
}

/* Commits the in-memory state.  If the serialized manifest is identical to the
 * last committed bytes nothing is written (idempotent re-registration leaves
 * the manifest byte-for-byte unchanged).  Otherwise: new blobs (if any) are
 * added to the chunk first, then the manifest is atomically replaced.  On any
 * failure the in-memory state is rolled back to the last committed manifest;
 * the caller returns the error and the visible state is the old one. */
static HoloObjRefError registry_commit(HoloObjRefRegistry *reg,
                                       const PendingSet *pending, char *error,
                                       size_t error_len) {
    char *new_bytes = NULL;
    size_t new_len = 0;
    char ebuf[256];
    HoloObjRefError err;
    int same;

    if (serialize_manifest(reg, &new_bytes, &new_len) != 0) {
        registry_rollback(reg);
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_OUT_OF_MEMORY,
                        "out of memory serializing registry");
    }
    same = reg->last_manifest != NULL && new_len == reg->last_manifest_len &&
           memcmp(new_bytes, reg->last_manifest, new_len) == 0;
    if (same) {
        if (pending->count > 0) {
            free(new_bytes);
            registry_rollback(reg);
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                            "internal error: new blobs without a manifest change");
        }
        free(new_bytes);
        return HOLO_OBJREF_OK;
    }
    /* Never publish a manifest that would not reopen: parse and validate the
     * candidate bytes with the same loader used by open() before touching any
     * file.  This is the safety net behind explicit API validation; a failure
     * leaves the old registry visible and reports INVALID_ARGUMENT. */
    {
        HoloObjRefRegistry candidate;
        char cbuf[256] = {0};
        memset(&candidate, 0, sizeof(candidate));
        if (registry_load_bytes(&candidate, new_bytes, new_len, 0, cbuf,
                                sizeof(cbuf)) != HOLO_OBJREF_OK) {
            registry_reset_arrays(&candidate);
            free(new_bytes);
            registry_rollback(reg);
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "registration cannot be committed: the new "
                            "registry would not reopen (%s)",
                            cbuf);
        }
        registry_reset_arrays(&candidate);
    }
    if (pending->count > 0) {
        err = write_blob_chunk(reg, pending, error, error_len);
        if (err != HOLO_OBJREF_OK) {
            free(new_bytes);
            registry_rollback(reg);
            return err;
        }
    }
    if (atomic_replace_file(reg->dir, HOLO_OBJREF_MANIFEST_TMP,
                            HOLO_OBJREF_MANIFEST_FILE, new_bytes, new_len,
                            ebuf, sizeof(ebuf)) != 0) {
        free(new_bytes);
        registry_rollback(reg);
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                        "%s", ebuf);
    }
    free(reg->last_manifest);
    reg->last_manifest = new_bytes;
    reg->last_manifest_len = new_len;
    reg->committed_blobs = reg->blob_count;
    return HOLO_OBJREF_OK;
}

/* ------------------------------------------------------------------------- */
/* Open / close                                                              */
/* ------------------------------------------------------------------------- */
static const char empty_manifest[] =
    "{\"format\":\"holo.object-registry.v1\",\"repos\":[],\"snapshots\":[],"
    "\"spaces\":[],\"objects\":[],\"bindings\":[],\"provenance\":[],"
    "\"index\":[],\"blobs\":[]}\n";

HoloObjRefError holo_objref_open(const char *dir, int create,
                                 HoloObjRefRegistry **out, char *error,
                                 size_t error_len) {
    char fmt_path[R_PATH];
    char manifest_path[R_PATH];
    char *fmt_data = NULL;
    size_t fmt_len = 0;
    char *manifest_data = NULL;
    size_t manifest_len = 0;
    int fmt_exists = 0;
    int manifest_exists = 0;
    int has_format = 0;
    HoloObjRefRegistry *reg = NULL;
    HoloObjRefError err;

    if (out != NULL) {
        *out = NULL;
    }
    if (dir == NULL || dir[0] == '\0' || out == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "registry directory is required");
    }
    if (strlen(dir) + 32 >= sizeof(reg->dir)) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "registry directory path is too long");
    }
    if (join_path(fmt_path, sizeof(fmt_path), dir, HOLO_OBJREF_FORMAT_FILE) !=
            0 ||
        join_path(manifest_path, sizeof(manifest_path), dir,
                  HOLO_OBJREF_MANIFEST_FILE) != 0) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "registry directory path is too long");
    }

    {
        int state = holo_path_state(dir);
        if (state == 0) {
            if (!create) {
                return fail_msg(error, error_len, HOLO_OBJREF_ERR_NOT_FOUND,
                                "registry directory %s does not exist", dir);
            }
            if (objref_mkdir(dir) != 0) {
                return fail_msg(error, error_len, HOLO_OBJREF_ERR_IO,
                                "cannot create registry directory %s", dir);
            }
        } else if (state < 0) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_IO,
                            "cannot determine state of registry directory %s",
                            dir);
        }
        if (holo_dir_is_empty(dir) == -1 && !create) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_NOT_FOUND,
                            "%s is not a readable registry directory", dir);
        }
    }

    /* FORMAT marker. */
    if (read_file_optional(fmt_path, &fmt_data, &fmt_len, 64, &fmt_exists, error,
                           error_len) != 0) {
        free(fmt_data);
        return HOLO_OBJREF_ERR_IO;
    }
    if (fmt_exists) {
        size_t n = fmt_len;
        while (n > 0 && (fmt_data[n - 1] == '\n' || fmt_data[n - 1] == '\r' ||
                         fmt_data[n - 1] == ' ' || fmt_data[n - 1] == '\t')) {
            n--;
        }
        if (!mem_eq(fmt_data, n, HOLO_OBJREF_REGISTRY_MARKER)) {
            char actual[40];
            size_t k = n < sizeof(actual) - 1 ? n : sizeof(actual) - 1;
            memcpy(actual, fmt_data, k);
            actual[k] = '\0';
            free(fmt_data);
            free(manifest_data);
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN,
                            "unsupported registry FORMAT '%s' (want %s)", actual,
                            HOLO_OBJREF_REGISTRY_MARKER);
        }
        has_format = 1;
        free(fmt_data);
        fmt_data = NULL;
    }

    /* Manifest.  A FORMAT without a manifest is a corrupt/partial registry; an
     * empty directory with create=1 is initialised; a missing manifest with
     * create=0 is simply "not found". */
    if (read_file_optional(manifest_path, &manifest_data, &manifest_len,
                           MAX_MANIFEST_BYTES, &manifest_exists, error,
                           error_len) != 0) {
        free(manifest_data);
        return HOLO_OBJREF_ERR_IO;
    }
    if (!manifest_exists) {
        if (has_format) {
            free(manifest_data);
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                            "FORMAT is present but registry.json is missing");
        }
        if (!create) {
            free(manifest_data);
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_NOT_FOUND,
                            "no object registry in %s", dir);
        }
        /* Initialise: FORMAT first, then the empty manifest atomically. */
        if (write_whole_file(fmt_path, HOLO_OBJREF_REGISTRY_MARKER "\n",
                             strlen(HOLO_OBJREF_REGISTRY_MARKER) + 1, error,
                             error_len) != 0) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED,
                            "cannot write registry FORMAT");
        }
        if (atomic_replace_file(dir, HOLO_OBJREF_MANIFEST_TMP,
                                HOLO_OBJREF_MANIFEST_FILE, empty_manifest,
                                sizeof(empty_manifest) - 1, error,
                                error_len) != 0) {
            holo_remove(fmt_path);
            return HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED;
        }
        manifest_data = (char *)malloc(sizeof(empty_manifest));
        if (manifest_data == NULL) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_OUT_OF_MEMORY,
                            "out of memory");
        }
        memcpy(manifest_data, empty_manifest, sizeof(empty_manifest));
        manifest_len = sizeof(empty_manifest) - 1;
        manifest_exists = 1;
        has_format = 1;
    } else if (!has_format) {
        free(manifest_data);
        return fail_msg(error, error_len,
                        HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN,
                        "registry.json is present but the FORMAT marker is "
                        "missing");
    }

    reg = (HoloObjRefRegistry *)calloc(1, sizeof(HoloObjRefRegistry));
    if (reg == NULL) {
        free(manifest_data);
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_OUT_OF_MEMORY,
                        "out of memory");
    }
    copy_str(reg->dir, sizeof(reg->dir), dir);
    err = registry_load_bytes(reg, manifest_data, manifest_len, 1, error,
                              error_len);
    if (err != HOLO_OBJREF_OK) {
        free(manifest_data);
        free(reg);
        return err;
    }
    reg->last_manifest = manifest_data;
    reg->last_manifest_len = manifest_len;
    *out = reg;
    return HOLO_OBJREF_OK;
}

void holo_objref_close(HoloObjRefRegistry *reg) {
    if (reg == NULL) {
        return;
    }
    registry_reset_arrays(reg);
    free(reg->last_manifest);
    reg->last_manifest = NULL;
    reg->last_manifest_len = 0;
    free(reg);
}

/* ------------------------------------------------------------------------- */
/* Registration helpers                                                      */
/* ------------------------------------------------------------------------- */
static int precision_rank(const char *s) {
    if (s == NULL) {
        return -1;
    }
    if (strcmp(s, "block") == 0) {
        return 0;
    }
    if (strcmp(s, "line") == 0) {
        return 1;
    }
    if (strcmp(s, "word") == 0) {
        return 2;
    }
    if (strcmp(s, "char") == 0) {
        return 3;
    }
    return -1;
}

static int mapping_present(long long page, const char *doc, const char *region,
                           int has_line_offset) {
    return page > 0 || (doc != NULL && doc[0] != '\0') ||
           (region != NULL && region[0] != '\0') || has_line_offset;
}

/* Validates and copies the optional logical mapping fields. */
static int fill_mapping(long long spec_page, const char *spec_doc,
                        const char *spec_region, int spec_has_line,
                        long long spec_line, long long *page, char *doc,
                        size_t doc_cap, char *region, size_t region_cap,
                        int *has_line, long long *line_off) {
    size_t n;
    if (spec_page < 0) {
        return -1;
    }
    *page = spec_page;
    doc[0] = '\0';
    region[0] = '\0';
    *has_line = 0;
    *line_off = 0;
    if (spec_doc != NULL) {
        n = strlen(spec_doc);
        if (n > 0) {
            if (n >= doc_cap || !utf8_valid((const unsigned char *)spec_doc, n)) {
                return -1;
            }
            memcpy(doc, spec_doc, n + 1);
        }
    }
    if (spec_region != NULL) {
        n = strlen(spec_region);
        if (n > 0) {
            if (n >= region_cap ||
                !utf8_valid((const unsigned char *)spec_region, n)) {
                return -1;
            }
            memcpy(region, spec_region, n + 1);
        }
    }
    if (spec_has_line) {
        if (spec_line < 0) {
            return -1;
        }
        *has_line = 1;
        *line_off = spec_line;
    }
    return 0;
}

/* Images: memory is RGB888, `width*height*3` bytes.  For page-image with
 * content both dimensions are required; for region/enhanced they may be 0
 * (unknown page geometry) or exact.  Returns 0 when consistent. */
static int image_dims_ok(int is_page, int has_content, long long w, long long h,
                         size_t len) {
    size_t maxsz = (size_t)-1;
    size_t expected;
    if (w < 0 || h < 0) {
        return -1;
    }
    if ((w == 0) != (h == 0)) {
        return -1;
    }
    if (!has_content) {
        return 0;
    }
    if (is_page) {
        if (w <= 0 || h <= 0) {
            return -1;
        }
    } else if (w == 0 && h == 0) {
        return 0;
    }
    if ((unsigned long long)w > (unsigned long long)maxsz / 3u ||
        (unsigned long long)h > (unsigned long long)maxsz / 3u) {
        return -1;
    }
    expected = (size_t)w * (size_t)h * 3u;
    if ((unsigned long long)h > 0 &&
        (unsigned long long)(expected / 3u / (size_t)h) != (unsigned long long)w) {
        return -1;
    }
    return len == expected ? 0 : -1;
}

typedef struct {
    const char *role;
    int is_image;
    int is_text;
    int has_content;
    const unsigned char *content_data;
    size_t content_len;
    char content_sha[R_SHA];
    long long content_bytes;
    int shared_space;
    char space_source[R_SRC];
    int space_new;
    const unsigned char *space_data;
    size_t space_data_len;
    char space_sha[R_SHA];
    long long space_bytes;
    int has_span;
    long long span_start;
    long long span_end;
    long long width;
    long long height;
    char precision[16];
    long long page;
    char doc[R_DOC];
    char region[R_REGION];
    int has_line_offset;
    long long line_offset;
} FacetPlan;

static HoloObjRefError pregrow_arrays(HoloObjRefRegistry *reg,
                                      PendingSet *pending, size_t blobs,
                                      size_t spaces, size_t bindings,
                                      size_t objects, size_t prov,
                                      size_t index) {
    if (blobs > 0 &&
        (array_room((void **)&reg->blobs, &reg->blob_cap,
                    reg->blob_count + blobs, sizeof(ObjBlob)) != 0 ||
         array_room((void **)&pending->items, &pending->cap,
                    pending->count + blobs, sizeof(PendingBlob)) != 0)) {
        return HOLO_OBJREF_ERR_OUT_OF_MEMORY;
    }
    if (spaces > 0 &&
        array_room((void **)&reg->spaces, &reg->space_cap,
                   reg->space_count + spaces, sizeof(ObjSpace)) != 0) {
        return HOLO_OBJREF_ERR_OUT_OF_MEMORY;
    }
    if (bindings > 0 &&
        array_room((void **)&reg->bindings, &reg->binding_cap,
                   reg->binding_count + bindings, sizeof(ObjBinding)) != 0) {
        return HOLO_OBJREF_ERR_OUT_OF_MEMORY;
    }
    if (objects > 0 &&
        array_room((void **)&reg->objects, &reg->object_cap,
                   reg->object_count + objects, sizeof(ObjObject)) != 0) {
        return HOLO_OBJREF_ERR_OUT_OF_MEMORY;
    }
    if (prov > 0 &&
        array_room((void **)&reg->provenance, &reg->provenance_cap,
                   reg->provenance_count + prov, sizeof(ObjProv)) != 0) {
        return HOLO_OBJREF_ERR_OUT_OF_MEMORY;
    }
    if (index > 0 &&
        array_room((void **)&reg->index, &reg->index_cap,
                   reg->index_count + index, sizeof(ObjIndexEntry)) != 0) {
        return HOLO_OBJREF_ERR_OUT_OF_MEMORY;
    }
    return HOLO_OBJREF_OK;
}

static int binding_matches_plan(const ObjBinding *b, const FacetPlan *p) {
    if (b->has_content != p->has_content) {
        return 0;
    }
    if (p->has_content &&
        (!str_eq(b->content_sha, p->content_sha) ||
         b->content_bytes != p->content_bytes)) {
        return 0;
    }
    if (!str_eq(b->space_source, p->shared_space ? p->space_source : "")) {
        return 0;
    }
    if (b->has_span != p->has_span) {
        return 0;
    }
    if (p->has_span &&
        (b->span_start != p->span_start || b->span_end != p->span_end)) {
        return 0;
    }
    if (b->width != p->width || b->height != p->height ||
        !str_eq(b->precision, p->precision) || b->page != p->page ||
        !str_eq(b->doc, p->doc) || !str_eq(b->region, p->region) ||
        b->has_line_offset != p->has_line_offset ||
        (p->has_line_offset && b->line_offset != p->line_offset)) {
        return 0;
    }
    return 1;
}

static void plan_to_binding(const FacetPlan *p, ObjBinding *b,
                            const char *repo, const char *object,
                            const char *role, const char *generation) {
    memset(b, 0, sizeof(*b));
    copy_str(b->repo, sizeof(b->repo), repo);
    copy_str(b->object, sizeof(b->object), object);
    copy_str(b->facet, sizeof(b->facet), role);
    copy_str(b->generation, sizeof(b->generation), generation);
    b->has_content = p->has_content;
    if (p->has_content) {
        copy_str(b->content_sha, sizeof(b->content_sha), p->content_sha);
        b->content_bytes = p->content_bytes;
    }
    if (p->shared_space) {
        copy_str(b->space_source, sizeof(b->space_source), p->space_source);
    }
    b->has_span = p->has_span;
    if (p->has_span) {
        b->span_start = p->span_start;
        b->span_end = p->span_end;
    }
    b->width = p->width;
    b->height = p->height;
    copy_str(b->precision, sizeof(b->precision), p->precision);
    b->page = p->page;
    copy_str(b->doc, sizeof(b->doc), p->doc);
    copy_str(b->region, sizeof(b->region), p->region);
    b->has_line_offset = p->has_line_offset;
    b->line_offset = p->has_line_offset ? p->line_offset : 0;
}

/* ------------------------------------------------------------------------- */
/* Repo / mount / snapshot / space registration                              */
/* ------------------------------------------------------------------------- */
HoloObjRefError holo_objref_add_repo(HoloObjRefRegistry *reg,
                                     const HoloObjRefRepoSpec *spec,
                                     char *error, size_t error_len) {
    char repo[R_REPO];
    const char *kind;
    const char *status;
    const char *ptrs[3];
    size_t i;
    ObjRepo *existing;
    PendingSet pending;
    HoloObjRefError err;

    if (reg == NULL || spec == NULL || spec->repo == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "repo spec and repo id are required");
    }
    err = classify_repo(spec->repo, strlen(spec->repo), repo, sizeof(repo));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "repo '%s' is not an identity",
                        spec->repo);
    }
    kind = spec->kind != NULL ? spec->kind : "local";
    if (!str_eq(kind, "local") && !str_eq(kind, "external")) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "repo kind must be local or external");
    }
    status = spec->status;
    if (status == NULL || status[0] == '\0') {
        status = str_eq(kind, "external") ? "offline" : "mounted";
    }
    if (!str_eq(status, "mounted") && !str_eq(status, "unmounted") &&
        !str_eq(status, "offline")) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "repo status must be mounted, unmounted or offline");
    }
    ptrs[0] = spec->mounted;
    ptrs[1] = spec->current;
    ptrs[2] = spec->fallback;
    for (i = 0; i < 3; i++) {
        if (ptrs[i] != NULL && ptrs[i][0] != '\0') {
            char tmp[R_SNAP];
            err = classify_snapshot_id(ptrs[i], strlen(ptrs[i]), tmp,
                                       sizeof(tmp));
            if (err != HOLO_OBJREF_OK) {
                return fail_msg(error, error_len, err,
                                "repo snapshot pointer '%s' is not an identity",
                                ptrs[i]);
            }
        }
    }
    existing = find_repo(reg, repo);
    if (existing != NULL) {
        if (!str_eq(existing->kind, kind) || !str_eq(existing->status, status) ||
            !str_eq(existing->mounted, spec->mounted ? spec->mounted : "") ||
            !str_eq(existing->current, spec->current ? spec->current : "") ||
            !str_eq(existing->fallback, spec->fallback ? spec->fallback : "")) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                            "repo %s is already registered with different "
                            "settings",
                            repo);
        }
        return HOLO_OBJREF_OK;
    }
    memset(&pending, 0, sizeof(pending));
    if (array_room((void **)&reg->repos, &reg->repo_cap, reg->repo_count + 1,
                   sizeof(ObjRepo)) != 0) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_OUT_OF_MEMORY,
                        "out of memory");
    }
    {
        ObjRepo *r = &reg->repos[reg->repo_count];
        memset(r, 0, sizeof(*r));
        copy_str(r->repo, sizeof(r->repo), repo);
        copy_str(r->kind, sizeof(r->kind), kind);
        copy_str(r->status, sizeof(r->status), status);
        copy_str(r->mounted, sizeof(r->mounted),
                 spec->mounted ? spec->mounted : "");
        copy_str(r->current, sizeof(r->current),
                 spec->current ? spec->current : "");
        copy_str(r->fallback, sizeof(r->fallback),
                 spec->fallback ? spec->fallback : "");
        reg->repo_count++;
    }
    return registry_commit(reg, &pending, error, error_len);
}

HoloObjRefError holo_objref_mount(HoloObjRefRegistry *reg, const char *repo,
                                  const char *snapshot, char *error,
                                  size_t error_len) {
    char repo_id[R_REPO];
    char snap_id[R_SNAP];
    ObjRepo *r;
    ObjSnapshot *s;
    PendingSet pending;
    HoloObjRefError err;

    if (reg == NULL || repo == NULL || snapshot == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "repo and snapshot are required");
    }
    err = classify_repo(repo, strlen(repo), repo_id, sizeof(repo_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "repo '%s' is not an identity",
                        repo);
    }
    r = find_repo(reg, repo_id);
    if (r == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_REPO_UNKNOWN,
                        "repo %s is not registered", repo_id);
    }
    err = classify_snapshot_id(snapshot, strlen(snapshot), snap_id,
                               sizeof(snap_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err,
                        "snapshot '%s' is not an identity", snapshot);
    }
    s = find_snapshot(reg, repo_id, snap_id);
    if (s == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_VERSION_NOT_FOUND,
                        "snapshot %s/%s is not registered", repo_id, snap_id);
    }
    if (str_eq(s->status, "reclaimed")) {
        return fail_msg(error, error_len,
                        HOLO_OBJREF_ERR_VERSION_NOT_RETAINED,
                        "snapshot %s/%s is reclaimed and cannot be mounted",
                        repo_id, snap_id);
    }
    if (!str_eq(s->status, "committed")) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                        "snapshot %s/%s is not committed", repo_id, snap_id);
    }
    if (str_eq(r->mounted, snap_id)) {
        return HOLO_OBJREF_OK;
    }
    memset(&pending, 0, sizeof(pending));
    copy_str(r->mounted, sizeof(r->mounted), snap_id);
    return registry_commit(reg, &pending, error, error_len);
}

static int snapshot_equal(const ObjSnapshot *a, const ObjSnapshot *b) {
    size_t i, j;
    if (!str_eq(a->repo, b->repo) || !str_eq(a->id, b->id) ||
        !str_eq(a->status, b->status) || !str_eq(a->retention, b->retention) ||
        a->unit_count != b->unit_count || a->pin_count != b->pin_count) {
        return 0;
    }
    for (i = 0; i < a->unit_count; i++) {
        int found = 0;
        for (j = 0; j < b->unit_count; j++) {
            if (str_eq(a->units[i].unit, b->units[j].unit) &&
                str_eq(a->units[i].generation, b->units[j].generation)) {
                found = 1;
                break;
            }
        }
        if (!found) {
            return 0;
        }
    }
    for (i = 0; i < a->pin_count; i++) {
        int found = 0;
        for (j = 0; j < b->pin_count; j++) {
            if (str_eq(a->pins[i].source, b->pins[j].source) &&
                str_eq(a->pins[i].sha, b->pins[j].sha)) {
                found = 1;
                break;
            }
        }
        if (!found) {
            return 0;
        }
    }
    return 1;
}

HoloObjRefError holo_objref_add_snapshot(HoloObjRefRegistry *reg,
                                         const HoloObjRefSnapshotSpec *spec,
                                         char *error, size_t error_len) {
    char repo_id[R_REPO];
    char snap_id[R_SNAP];
    const char *status;
    const char *retention;
    ObjSnapshot *existing;
    ObjSnapshot *s;
    PendingSet pending;
    HoloObjRefError err;
    size_t i, j;

    if (reg == NULL || spec == NULL || spec->repo == NULL || spec->id == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "snapshot spec, repo and id are required");
    }
    if (spec->unit_count > MAX_UNITS || spec->pin_count > MAX_PINS) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "snapshot exceeds the unit/pin limit");
    }
    err = classify_repo(spec->repo, strlen(spec->repo), repo_id,
                        sizeof(repo_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "repo '%s' is not an identity",
                        spec->repo);
    }
    if (find_repo(reg, repo_id) == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_REPO_UNKNOWN,
                        "repo %s is not registered", repo_id);
    }
    err = classify_snapshot_id(spec->id, strlen(spec->id), snap_id,
                               sizeof(snap_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err,
                        "snapshot '%s' is not an identity", spec->id);
    }
    status = (spec->status != NULL && spec->status[0] != '\0') ? spec->status
                                                               : "committed";
    if (!str_eq(status, "committed") && !str_eq(status, "reclaimed")) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "snapshot status must be committed or reclaimed");
    }
    retention = (spec->retention != NULL && spec->retention[0] != '\0')
                    ? spec->retention
                    : "page-preserving";
    if (!is_token_cstr(retention, 31)) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "snapshot retention '%s' is not a valid variant token",
                        retention);
    }
    for (i = 0; i < spec->unit_count; i++) {
        const HoloObjRefUnitSpec *u = &spec->units[i];
        char gen[R_GEN];
        if (u->unit == NULL || !match_lower_ident(u->unit, strlen(u->unit), 64)) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_UNIT_UNKNOWN,
                            "unit '%s' is not a valid unit id",
                            u->unit ? u->unit : "");
        }
        err = classify_generation(u->generation != NULL ? u->generation : "",
                                  u->generation != NULL ? strlen(u->generation)
                                                        : 0,
                                  gen, sizeof(gen));
        if (err != HOLO_OBJREF_OK) {
            return fail_msg(error, error_len, err,
                            "generation '%s' is not an identity",
                            u->generation ? u->generation : "");
        }
        for (j = 0; j < i; j++) {
            if (str_eq(spec->units[j].unit, u->unit)) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "snapshot maps unit %s twice", u->unit);
            }
        }
    }
    for (i = 0; i < spec->pin_count; i++) {
        const HoloObjRefSourcePin *p = &spec->pins[i];
        if (p->source == NULL || !is_token_cstr(p->source, 31) ||
            p->sha256 == NULL || !match_sha64(p->sha256, strlen(p->sha256))) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_DIGEST_FORMAT_INVALID,
                            "snapshot pin %zu needs a source token and 64-hex "
                            "sha256",
                            i);
        }
        for (j = 0; j < i; j++) {
            if (str_eq(spec->pins[j].source, p->source)) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "snapshot pins source %s twice", p->source);
            }
        }
    }
    existing = find_snapshot(reg, repo_id, snap_id);
    if (existing != NULL) {
        ObjSnapshot tmp;
        memset(&tmp, 0, sizeof(tmp));
        copy_str(tmp.repo, sizeof(tmp.repo), repo_id);
        copy_str(tmp.id, sizeof(tmp.id), snap_id);
        copy_str(tmp.status, sizeof(tmp.status), status);
        copy_str(tmp.retention, sizeof(tmp.retention), retention);
        for (i = 0; i < spec->unit_count; i++) {
            copy_str(tmp.units[i].unit, sizeof(tmp.units[i].unit),
                     spec->units[i].unit);
            copy_str(tmp.units[i].generation, sizeof(tmp.units[i].generation),
                     spec->units[i].generation);
        }
        tmp.unit_count = spec->unit_count;
        for (i = 0; i < spec->pin_count; i++) {
            copy_str(tmp.pins[i].source, sizeof(tmp.pins[i].source),
                     spec->pins[i].source);
            copy_str(tmp.pins[i].sha, sizeof(tmp.pins[i].sha),
                     spec->pins[i].sha256);
        }
        tmp.pin_count = spec->pin_count;
        if (!snapshot_equal(existing, &tmp)) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                            "snapshot %s/%s is already registered differently",
                            repo_id, snap_id);
        }
        return HOLO_OBJREF_OK;
    }
    memset(&pending, 0, sizeof(pending));
    if (array_room((void **)&reg->snapshots, &reg->snapshot_cap,
                   reg->snapshot_count + 1, sizeof(ObjSnapshot)) != 0) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_OUT_OF_MEMORY,
                        "out of memory");
    }
    s = &reg->snapshots[reg->snapshot_count];
    memset(s, 0, sizeof(*s));
    copy_str(s->repo, sizeof(s->repo), repo_id);
    copy_str(s->id, sizeof(s->id), snap_id);
    copy_str(s->status, sizeof(s->status), status);
    copy_str(s->retention, sizeof(s->retention), retention);
    for (i = 0; i < spec->unit_count; i++) {
        copy_str(s->units[i].unit, sizeof(s->units[i].unit),
                 spec->units[i].unit);
        copy_str(s->units[i].generation, sizeof(s->units[i].generation),
                 spec->units[i].generation);
    }
    s->unit_count = spec->unit_count;
    for (i = 0; i < spec->pin_count; i++) {
        copy_str(s->pins[i].source, sizeof(s->pins[i].source),
                 spec->pins[i].source);
        copy_str(s->pins[i].sha, sizeof(s->pins[i].sha), spec->pins[i].sha256);
    }
    s->pin_count = spec->pin_count;
    reg->snapshot_count++;
    return registry_commit(reg, &pending, error, error_len);
}

HoloObjRefError holo_objref_put_space(HoloObjRefRegistry *reg, const char *repo,
                                      const char *unit, const char *source,
                                      const char *generation,
                                      const unsigned char *bytes, size_t len,
                                      char *error, size_t error_len) {
    char repo_id[R_REPO];
    char gen[R_GEN];
    char sha[R_SHA];
    ObjSpace *sp;
    PendingSet pending;
    HoloObjRefError err;

    if (reg == NULL || repo == NULL || unit == NULL || source == NULL ||
        generation == NULL || bytes == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "repo, unit, source, generation and bytes are required");
    }
    if (len == 0) {
        /* K1 v1 spans are start < end; a zero-byte shared space has no
         * selectable span and would make a text-file binding unrepresentable. */
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "logical space bytes must be non-empty");
    }
    err = classify_repo(repo, strlen(repo), repo_id, sizeof(repo_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "repo '%s' is not an identity",
                        repo);
    }
    if (find_repo(reg, repo_id) == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_REPO_UNKNOWN,
                        "repo %s is not registered", repo_id);
    }
    if (!match_lower_ident(unit, strlen(unit), 64)) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_UNIT_UNKNOWN,
                        "unit '%s' is not a valid unit id", unit);
    }
    if (!is_token_cstr(source, 31)) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "space source '%s' is not a valid token", source);
    }
    err = classify_generation(generation, strlen(generation), gen, sizeof(gen));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err,
                        "generation '%s' is not an identity", generation);
    }
    sha_hex(bytes, len, sha);
    sp = find_space(reg, repo_id, unit, source, gen);
    if (sp != NULL) {
        if (!str_eq(sp->sha, sha) ||
            (unsigned long long)sp->bytes != (unsigned long long)len) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                            "space %s/%s/%s/%s is already registered with "
                            "different bytes",
                            repo_id, unit, source, gen);
        }
        return HOLO_OBJREF_OK;
    }
    memset(&pending, 0, sizeof(pending));
    err = pregrow_arrays(reg, &pending, 1, 1, 0, 0, 0, 0);
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "out of memory");
    }
    err = pending_add(reg, &pending, sha, bytes, len);
    if (err != HOLO_OBJREF_OK) {
        pending_free(&pending);
        return fail_msg(error, error_len, err, "out of memory");
    }
    sp = &reg->spaces[reg->space_count];
    memset(sp, 0, sizeof(*sp));
    copy_str(sp->repo, sizeof(sp->repo), repo_id);
    copy_str(sp->unit, sizeof(sp->unit), unit);
    copy_str(sp->source, sizeof(sp->source), source);
    copy_str(sp->generation, sizeof(sp->generation), gen);
    copy_str(sp->sha, sizeof(sp->sha), sha);
    sp->bytes = (long long)len;
    reg->space_count++;
    err = registry_commit(reg, &pending, error, error_len);
    pending_free(&pending);
    return err;
}

/* ------------------------------------------------------------------------- */
/* Object registration                                                       */
/* ------------------------------------------------------------------------- */
HoloObjRefError holo_objref_register_object(HoloObjRefRegistry *reg,
                                            const HoloObjRefObjectSpec *spec,
                                            char *error, size_t error_len) {
    char repo_id[R_REPO];
    char object_id[R_OBJ];
    char kind[R_KIND];
    char unit[R_UNIT];
    char gen[R_GEN];
    int has_unit = 0;
    FacetPlan plans[MAX_FACETS];
    size_t facet_count;
    size_t i, j;
    ObjRepo *repo;
    ObjObject *existing;
    int new_obj = 0;
    int set_default = 0;
    char default_role[R_ROLE];
    int has_default = 0;
    int new_bindings = 0;
    int new_spaces = 0;
    PendingSet pending;
    HoloObjRefError err;

    if (reg == NULL || spec == NULL || spec->repo == NULL ||
        spec->object == NULL || spec->kind == NULL || spec->facets == NULL ||
        spec->facet_count == 0 || spec->facet_count > MAX_FACETS) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "object spec needs repo, object, kind and 1..%d facets",
                        MAX_FACETS);
    }
    if (spec->introduced_count > MAX_INTRODUCED) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "object exceeds the introduced-snapshot limit");
    }
    memset(plans, 0, sizeof(plans));
    memset(&pending, 0, sizeof(pending));
    facet_count = spec->facet_count;

    err = classify_repo(spec->repo, strlen(spec->repo), repo_id,
                        sizeof(repo_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "repo '%s' is not an identity",
                        spec->repo);
    }
    repo = find_repo(reg, repo_id);
    if (repo == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_REPO_UNKNOWN,
                        "repo %s is not registered", repo_id);
    }
    err = classify_object(spec->object, strlen(spec->object), object_id,
                          sizeof(object_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "object '%s' is not an identity",
                        spec->object);
    }
    if (!is_token_cstr(spec->kind, 31)) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "object kind '%s' is not a valid token", spec->kind);
    }
    copy_str(kind, sizeof(kind), spec->kind);
    if (spec->unit != NULL && spec->unit[0] != '\0') {
        has_unit = 1;
        if (!match_lower_ident(spec->unit, strlen(spec->unit), 64)) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_UNIT_UNKNOWN,
                            "unit '%s' is not a valid unit id", spec->unit);
        }
        if (spec->generation == NULL || spec->generation[0] == '\0') {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "a unit-owned object requires a generation");
        }
        err = classify_generation(spec->generation, strlen(spec->generation),
                                  gen, sizeof(gen));
        if (err != HOLO_OBJREF_OK) {
            return fail_msg(error, error_len, err,
                            "generation '%s' is not an identity",
                            spec->generation);
        }
        copy_str(unit, sizeof(unit), spec->unit);
    } else {
        if (spec->generation != NULL && spec->generation[0] != '\0') {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "a unitless object must not declare a generation");
        }
        gen[0] = '\0';
    }

    /* ---- facet plans (pure validation, no mutation) ---- */
    for (i = 0; i < facet_count; i++) {
        const HoloObjRefFacetSpec *fs = &spec->facets[i];
        FacetPlan *p = &plans[i];
        if (fs->role == NULL || role_default_media(fs->role) == NULL) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_FACET_ROLE_UNSUPPORTED,
                            "facet role is not a v1 role");
        }
        for (j = 0; j < i; j++) {
            if (str_eq(plans[j].role, fs->role)) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "facet role %s is declared twice", fs->role);
            }
        }
        p->role = fs->role;
        p->is_text = role_is_text(fs->role);
        p->is_image = role_is_image(fs->role);
        if (fill_mapping(fs->page, fs->doc, fs->region, fs->has_line_offset,
                         fs->line_offset, &p->page, p->doc, sizeof(p->doc),
                         p->region, sizeof(p->region), &p->has_line_offset,
                         &p->line_offset) != 0) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "facet %s has invalid mapping fields", fs->role);
        }
        if (p->is_image) {
            const char *prec =
                (fs->precision != NULL && fs->precision[0] != '\0')
                    ? fs->precision
                    : "block";
            if (precision_rank(prec) < 0) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "facet %s has unknown precision '%s'", fs->role,
                                prec);
            }
            copy_str(p->precision, sizeof(p->precision), prec);
            p->width = fs->width;
            p->height = fs->height;
            if (fs->content != NULL && fs->content_len == 0) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "facet %s has zero content bytes; omit content "
                                "to declare an unavailable image",
                                fs->role);
            }
            if (fs->content != NULL) {
                if ((unsigned long long)fs->content_len >
                    0x7fffffffffffffffULL) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "facet content is too large");
                }
                if (image_dims_ok(str_eq(fs->role, "page-image"), 1, fs->width,
                                  fs->height, fs->content_len) != 0) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "facet %s dimensions do not match its "
                                    "RGB888 content (%zu bytes)",
                                    fs->role, fs->content_len);
                }
                p->has_content = 1;
                p->content_data = fs->content;
                p->content_len = fs->content_len;
                p->content_bytes = (long long)fs->content_len;
                sha_hex(fs->content, fs->content_len, p->content_sha);
            } else {
                if (image_dims_ok(str_eq(fs->role, "page-image"), 0, fs->width,
                                  fs->height, 0) != 0) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "facet %s has invalid image dimensions",
                                    fs->role);
                }
            }
            continue;
        }
        /* text facet */
        if (fs->space != NULL && fs->space[0] != '\0') {
            const ObjSpace *ex;
            if (!has_unit) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "facet %s binds a logical space but the object "
                                "has no unit",
                                fs->role);
            }
            if (!is_token_cstr(fs->space, 31)) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "space source '%s' is not a valid token",
                                fs->space);
            }
            p->shared_space = 1;
            copy_str(p->space_source, sizeof(p->space_source), fs->space);
            ex = find_space_c(reg, repo_id, unit, fs->space, gen);
            if (fs->space_bytes != NULL && fs->space_len == 0) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "logical space %s may not be empty", fs->space);
            }
            if (ex != NULL) {
                if (ex->bytes <= 0) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "logical space %s/%s/%s/%s has no bytes",
                                    repo_id, unit, fs->space, gen);
                }
                if (fs->space_bytes != NULL) {
                    char ssha[R_SHA];
                    sha_hex(fs->space_bytes, fs->space_len, ssha);
                    if (!str_eq(ssha, ex->sha) ||
                        (unsigned long long)ex->bytes !=
                            (unsigned long long)fs->space_len) {
                        return fail_msg(error, error_len,
                                        HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                                        "space %s/%s/%s/%s is registered with "
                                        "different bytes",
                                        repo_id, unit, fs->space, gen);
                    }
                }
                copy_str(p->space_sha, sizeof(p->space_sha), ex->sha);
                p->space_bytes = ex->bytes;
                p->space_data = fs->space_bytes;
                p->space_data_len = fs->space_len;
            } else {
                if (fs->space_bytes == NULL) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "space %s/%s/%s is not registered", repo_id,
                                    fs->space, gen);
                }
                if ((unsigned long long)fs->space_len >
                    0x7fffffffffffffffULL) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "space is too large");
                }
                p->space_new = 1;
                p->space_data = fs->space_bytes;
                p->space_data_len = fs->space_len;
                p->space_bytes = (long long)fs->space_len;
                sha_hex(fs->space_bytes, fs->space_len, p->space_sha);
                if (str_eq(fs->role, "ocr-text") && !fs->has_span) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "ocr-text facet %s needs an explicit span "
                                    "in its logical space",
                                    fs->role);
                }
            }
            /* A second facet in the same call may request the same new space. */
            for (j = 0; j < i; j++) {
                if (plans[j].shared_space && plans[j].space_new &&
                    str_eq(plans[j].space_source, p->space_source)) {
                    if (!str_eq(plans[j].space_sha, p->space_sha) ||
                        plans[j].space_bytes != p->space_bytes) {
                        return fail_msg(error, error_len,
                                        HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                                        "two facets request different bytes for "
                                        "space %s",
                                        p->space_source);
                    }
                    p->space_new = 0;
                }
            }
            if (str_eq(fs->role, "text-file")) {
                if (fs->content != NULL) {
                    char csha[R_SHA];
                    sha_hex(fs->content, fs->content_len, csha);
                    if (!str_eq(csha, p->space_sha) ||
                        (unsigned long long)fs->content_len !=
                            (unsigned long long)p->space_bytes) {
                        return fail_msg(error, error_len,
                                        HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                        "text-file content must equal its "
                                        "logical space bytes");
                    }
                    p->content_data = fs->content;
                    p->content_len = fs->content_len;
                } else {
                    p->content_data = p->space_data;
                    p->content_len = p->space_data_len;
                }
                p->has_content = 1;
                p->content_bytes = p->space_bytes;
                copy_str(p->content_sha, sizeof(p->content_sha), p->space_sha);
                if (fs->has_span) {
                    if (fs->span_start < 0 || fs->span_start >= fs->span_end ||
                        fs->span_end > p->space_bytes) {
                        return fail_msg(error, error_len,
                                        HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                        "facet %s span is outside the space",
                                        fs->role);
                    }
                    p->has_span = 1;
                    p->span_start = fs->span_start;
                    p->span_end = fs->span_end;
                } else {
                    p->has_span = 1;
                    p->span_start = 0;
                    p->span_end = p->space_bytes;
                }
            } else {
                if (fs->content == NULL || fs->content_len == 0) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "facet %s needs non-empty content bytes",
                                    fs->role);
                }
                if (!fs->has_span || fs->span_start < 0 ||
                    fs->span_start >= fs->span_end ||
                    fs->span_end > p->space_bytes) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "facet %s needs a span inside its logical "
                                    "space",
                                    fs->role);
                }
                if ((unsigned long long)fs->content_len >
                    0x7fffffffffffffffULL) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "facet content is too large");
                }
                p->has_content = 1;
                p->content_data = fs->content;
                p->content_len = fs->content_len;
                p->content_bytes = (long long)fs->content_len;
                sha_hex(fs->content, fs->content_len, p->content_sha);
                p->has_span = 1;
                p->span_start = fs->span_start;
                p->span_end = fs->span_end;
            }
        } else {
            if (fs->space_bytes != NULL) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "space_bytes requires a space source");
            }
            if (fs->content == NULL || fs->content_len == 0) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "facet %s needs non-empty content bytes",
                                fs->role);
            }
            if ((unsigned long long)fs->content_len > 0x7fffffffffffffffULL) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "facet content is too large");
            }
            p->has_content = 1;
            p->content_data = fs->content;
            p->content_len = fs->content_len;
            p->content_bytes = (long long)fs->content_len;
            sha_hex(fs->content, fs->content_len, p->content_sha);
            if (fs->has_span) {
                if (fs->span_start < 0 || fs->span_start >= fs->span_end ||
                    fs->span_end > (long long)fs->content_len) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "facet %s span is outside its content",
                                    fs->role);
                }
                p->has_span = 1;
                p->span_start = fs->span_start;
                p->span_end = fs->span_end;
            } else {
                p->has_span = 1;
                p->span_start = 0;
                p->span_end = (long long)fs->content_len;
            }
        }
    }

    /* ---- default facet ---- */
    if (spec->default_facet != NULL && spec->default_facet[0] != '\0') {
        int found = 0;
        if (role_default_media(spec->default_facet) == NULL) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_FACET_ROLE_UNSUPPORTED,
                            "default facet '%s' is not a v1 role",
                            spec->default_facet);
        }
        for (i = 0; i < facet_count; i++) {
            if (str_eq(plans[i].role, spec->default_facet)) {
                found = 1;
                break;
            }
        }
        if (!found) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "default facet '%s' is not one of this object's "
                            "facets",
                            spec->default_facet);
        }
        has_default = 1;
        copy_str(default_role, sizeof(default_role), spec->default_facet);
    }

    /* ---- introduced snapshots (explicit list) ---- */
    for (i = 0; i < spec->introduced_count; i++) {
        char sid[R_SNAP];
        const ObjSnapshot *sn;
        if (spec->introduced[i] == NULL) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "introduced snapshot %zu is null", i);
        }
        err = classify_snapshot_id(spec->introduced[i],
                                   strlen(spec->introduced[i]), sid,
                                   sizeof(sid));
        if (err != HOLO_OBJREF_OK) {
            return fail_msg(error, error_len, err,
                            "introduced snapshot '%s' is not an identity",
                            spec->introduced[i]);
        }
        sn = find_snapshot_c(reg, repo_id, sid);
        if (sn == NULL) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_VERSION_NOT_FOUND,
                            "introduced snapshot %s/%s is not registered",
                            repo_id, sid);
        }
        if (has_unit && find_unit(sn, unit) == NULL) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "introduced snapshot %s does not contain unit %s",
                            sid, unit);
        }
        if (has_unit) {
            const ObjUnit *u = find_unit(sn, unit);
            if (u == NULL || !str_eq(u->generation, gen)) {
                /* The object gets its bindings at `gen` in this call.  A
                 * snapshot mapping the unit to any other generation would make
                 * the introduced membership vacuous ("member without a
                 * representation", which used to commit and then reopen as
                 * SNAPSHOT_CORRUPT). */
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "introduced snapshot %s maps unit %s to %s, "
                                "not the registered generation %s",
                                sid, unit, u != NULL ? u->generation : "(none)",
                                gen);
            }
        }
        for (j = 0; j < i; j++) {
            if (str_eq(spec->introduced[j], sid)) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "introduced snapshot %s is listed twice", sid);
            }
        }
    }

    /* ---- compare with an existing object (immutability/conflict checks) ---- */
    existing = find_object(reg, repo_id, object_id);
    if (existing != NULL) {
        if (existing->promoted) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                            "object %s/%s is a promoted node; use "
                            "holo_objref_promote",
                            repo_id, object_id);
        }
        if (existing->introduced_count == 0 && spec->introduced_count > 0) {
            /* Membership of a binding-derived base object is derived from its
             * bindings.  Switching it to an explicit list here would silently
             * narrow membership for earlier snapshots (old references would
             * start failing with OBJECT_NOT_IN_VERSION); reject instead of
             * mutating the membership mode. */
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "object %s/%s is a binding-derived base object; an "
                            "explicit introduced list cannot be added by "
                            "re-registration",
                            repo_id, object_id);
        }
        if (!str_eq(existing->kind, kind) || existing->has_unit != has_unit ||
            (has_unit && !str_eq(existing->unit, unit))) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                            "object %s/%s is already registered with a different "
                            "kind or unit",
                            repo_id, object_id);
        }
        if (has_default) {
            if (existing->has_default &&
                !str_eq(existing->default_facet, default_role)) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                                "object %s/%s already has default facet %s",
                                repo_id, object_id,
                                existing->default_facet);
            }
            if (!existing->has_default) {
                set_default = 1;
            }
        }
        for (i = 0; i < facet_count; i++) {
            const ObjBinding *b;
            if (!object_has_facet(existing, plans[i].role) &&
                existing->facet_count >= MAX_FACETS) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "object %s/%s exceeds the facet limit",
                                repo_id, object_id);
            }
            b = find_binding_c(reg, repo_id, object_id, plans[i].role, gen);
            if (b != NULL) {
                if (!binding_matches_plan(b, &plans[i])) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                                    "object %s/%s facet %s version %s is "
                                    "already registered with different content "
                                    "or mapping",
                                    repo_id, object_id, plans[i].role,
                                    has_unit ? gen : "(unitless)");
                }
            } else {
                new_bindings++;
            }
        }
        if (existing->introduced_count + spec->introduced_count >
            MAX_INTRODUCED) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "object %s/%s exceeds the introduced-snapshot limit",
                            repo_id, object_id);
        }
    } else {
        new_obj = 1;
        new_bindings = (int)facet_count;
    }
    for (i = 0; i < facet_count; i++) {
        if (plans[i].shared_space && plans[i].space_new) {
            new_spaces++;
        }
    }

    /* ---- mutation: all capacities are reserved up front so the only
     * remaining failure mode is the atomic commit itself (which rolls back). */
    {
        size_t blobs_needed = facet_count * 2u + 1u;
        err = pregrow_arrays(reg, &pending, blobs_needed, (size_t)new_spaces + 1,
                             (size_t)new_bindings + 1, new_obj ? 1 : 0, 0, 0);
        if (err != HOLO_OBJREF_OK) {
            pending_free(&pending);
            return fail_msg(error, error_len, err, "out of memory");
        }
    }
    for (i = 0; i < facet_count; i++) {
        FacetPlan *p = &plans[i];
        if (p->has_content) {
            if (blob_index(reg, p->content_sha) < 0 &&
                (p->content_data == NULL || p->content_len == 0) &&
                p->content_bytes > 0) {
                pending_free(&pending);
                registry_rollback(reg);
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                                "facet %s references content bytes that were "
                                "neither supplied nor previously stored",
                                p->role);
            }
            err = pending_add(reg, &pending, p->content_sha, p->content_data,
                              p->content_len);
            if (err != HOLO_OBJREF_OK) {
                pending_free(&pending);
                registry_rollback(reg);
                return fail_msg(error, error_len, err,
                                "cannot stage content blob");
            }
        }
        if (p->shared_space && p->space_new) {
            ObjSpace *sp;
            if (find_space(reg, repo_id, unit, p->space_source, gen) != NULL) {
                /* Another facet in this call already added it. */
                p->space_new = 0;
                continue;
            }
            /* A logical space's bytes are content too: the space's digest must
             * exist in the blob table so resolve can read it and snapshot pins
             * can be checked.  Dedup keeps it to one blob when a facet already
             * carries the same bytes. */
            err = pending_add(reg, &pending, p->space_sha, p->space_data,
                              p->space_data_len);
            if (err != HOLO_OBJREF_OK) {
                pending_free(&pending);
                registry_rollback(reg);
                return fail_msg(error, error_len, err,
                                "cannot stage logical-space blob");
            }
            sp = &reg->spaces[reg->space_count];
            memset(sp, 0, sizeof(*sp));
            copy_str(sp->repo, sizeof(sp->repo), repo_id);
            copy_str(sp->unit, sizeof(sp->unit), unit);
            copy_str(sp->source, sizeof(sp->source), p->space_source);
            copy_str(sp->generation, sizeof(sp->generation), gen);
            copy_str(sp->sha, sizeof(sp->sha), p->space_sha);
            sp->bytes = p->space_bytes;
            reg->space_count++;
        }
    }
    if (new_obj) {
        ObjObject *o = &reg->objects[reg->object_count];
        memset(o, 0, sizeof(*o));
        copy_str(o->repo, sizeof(o->repo), repo_id);
        copy_str(o->object, sizeof(o->object), object_id);
        copy_str(o->kind, sizeof(o->kind), kind);
        o->has_unit = has_unit;
        if (has_unit) {
            copy_str(o->unit, sizeof(o->unit), unit);
        }
        o->has_default = has_default;
        if (has_default) {
            copy_str(o->default_facet, sizeof(o->default_facet), default_role);
        }
        for (i = 0; i < facet_count; i++) {
            copy_str(o->facets[i].role, sizeof(o->facets[i].role), plans[i].role);
            copy_str(o->facets[i].media, sizeof(o->facets[i].media),
                     role_default_media(plans[i].role));
        }
        o->facet_count = facet_count;
        for (i = 0; i < spec->introduced_count; i++) {
            copy_str(o->introduced[i], sizeof(o->introduced[i]),
                     spec->introduced[i]);
        }
        o->introduced_count = spec->introduced_count;
        reg->object_count++;
    } else {
        ObjObject *o = existing;
        if (set_default) {
            o->has_default = 1;
            copy_str(o->default_facet, sizeof(o->default_facet), default_role);
        }
        for (i = 0; i < facet_count; i++) {
            if (!object_has_facet(o, plans[i].role)) {
                copy_str(o->facets[o->facet_count].role,
                         sizeof(o->facets[o->facet_count].role), plans[i].role);
                copy_str(o->facets[o->facet_count].media,
                         sizeof(o->facets[o->facet_count].media),
                         role_default_media(plans[i].role));
                o->facet_count++;
            }
        }
        for (i = 0; i < spec->introduced_count; i++) {
            if (!object_has_introduced(o, spec->introduced[i])) {
                copy_str(o->introduced[o->introduced_count],
                         sizeof(o->introduced[o->introduced_count]),
                         spec->introduced[i]);
                o->introduced_count++;
            }
        }
    }
    for (i = 0; i < facet_count; i++) {
        FacetPlan *p = &plans[i];
        ObjBinding *b;
        if (find_binding(reg, repo_id, object_id, p->role, gen) != NULL) {
            continue;
        }
        b = &reg->bindings[reg->binding_count];
        plan_to_binding(p, b, repo_id, object_id, p->role, gen);
        reg->binding_count++;
    }
    err = registry_commit(reg, &pending, error, error_len);
    pending_free(&pending);
    return err;
}

/* ------------------------------------------------------------------------- */
/* Promotion and explicit membership                                         */
/* ------------------------------------------------------------------------- */
/* Optional provenance metadata (K1 §7.1: operation_ref, recorded time,
 * operator).  NULL/"" means "not supplied" and is stored as absent; a
 * supplied value must be valid UTF-8 within the documented capacity. */
static HoloObjRefError meta_opt_str(const char *s, size_t cap, const char *name,
                                    char *dst, char *error, size_t error_len) {
    size_t n;
    dst[0] = '\0';
    if (s == NULL || s[0] == '\0') {
        return HOLO_OBJREF_OK;
    }
    n = strlen(s);
    if (n >= cap) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "%s is too long (max %zu bytes)", name, cap - 1);
    }
    if (!utf8_valid((const unsigned char *)s, n)) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "%s must be valid UTF-8", name);
    }
    memcpy(dst, s, n + 1);
    return HOLO_OBJREF_OK;
}

HoloObjRefError holo_objref_promote(HoloObjRefRegistry *reg,
                                    const HoloObjRefPromoteSpec *spec,
                                    char *error, size_t error_len) {
    char repo_id[R_REPO];
    char src_id[R_OBJ];
    char new_id[R_OBJ];
    char kind[R_KIND];
    char from_snap[R_SNAP];
    char gen[R_GEN];
    const char *introduced[MAX_INTRODUCED];
    size_t intro_count = 0;
    const ObjObject *src;
    const ObjSnapshot *snap;
    const ObjBinding *src_binding;
    ObjObject *existing;
    ObjBinding *new_binding;
    ObjProv *edge;
    char opref[R_OPREF];
    char rec_at[R_TIME];
    char rec_by[R_OPER];
    int fill_opref = 0, fill_rec_at = 0, fill_rec_by = 0;
    PendingSet pending;
    HoloObjRefError err;
    size_t i, j;

    if (reg == NULL || spec == NULL || spec->repo == NULL ||
        spec->source_object == NULL || spec->source_facet == NULL ||
        spec->from_snapshot == NULL || spec->new_object == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "promotion needs repo, source_object, source_facet, "
                        "from_snapshot and new_object");
    }
    if (spec->introduced_count > MAX_INTRODUCED) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "promotion exceeds the introduced-snapshot limit");
    }
    err = meta_opt_str(spec->operation_ref, sizeof(opref), "operation_ref", opref,
                       error, error_len);
    if (err != HOLO_OBJREF_OK) {
        return err;
    }
    err = meta_opt_str(spec->recorded_at, sizeof(rec_at), "recorded_at", rec_at,
                       error, error_len);
    if (err != HOLO_OBJREF_OK) {
        return err;
    }
    err = meta_opt_str(spec->recorded_by, sizeof(rec_by), "recorded_by", rec_by,
                       error, error_len);
    if (err != HOLO_OBJREF_OK) {
        return err;
    }
    memset(&pending, 0, sizeof(pending));
    err = classify_repo(spec->repo, strlen(spec->repo), repo_id,
                        sizeof(repo_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "repo '%s' is not an identity",
                        spec->repo);
    }
    if (find_repo(reg, repo_id) == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_REPO_UNKNOWN,
                        "repo %s is not registered", repo_id);
    }
    err = classify_object(spec->source_object, strlen(spec->source_object),
                          src_id, sizeof(src_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err,
                        "source object '%s' is not an identity",
                        spec->source_object);
    }
    if (role_default_media(spec->source_facet) == NULL) {
        return fail_msg(error, error_len,
                        HOLO_OBJREF_ERR_FACET_ROLE_UNSUPPORTED,
                        "source facet is not a v1 role");
    }
    err = classify_snapshot_id(spec->from_snapshot, strlen(spec->from_snapshot),
                               from_snap, sizeof(from_snap));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err,
                        "from_snapshot '%s' is not an identity",
                        spec->from_snapshot);
    }
    err = classify_object(spec->new_object, strlen(spec->new_object), new_id,
                          sizeof(new_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err,
                        "new object '%s' is not an identity", spec->new_object);
    }
    if (str_eq(src_id, new_id)) {
        return fail_msg(error, error_len,
                        HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                        "a promoted node must be a new object, not the source");
    }
    {
        const char *k = (spec->kind != NULL && spec->kind[0] != '\0')
                            ? spec->kind
                            : "ocr-node";
        if (!is_token_cstr(k, 31)) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "promotion kind '%s' is not a valid token", k);
        }
        copy_str(kind, sizeof(kind), k);
    }
    src = find_object_c(reg, repo_id, src_id);
    if (src == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_OBJECT_NOT_FOUND,
                        "source object %s/%s is not registered", repo_id, src_id);
    }
    if (!object_has_facet(src, spec->source_facet)) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_FACET_NOT_FOUND,
                        "source object %s has no facet %s", src_id,
                        spec->source_facet);
    }
    snap = find_snapshot_c(reg, repo_id, from_snap);
    if (snap == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_VERSION_NOT_FOUND,
                        "snapshot %s/%s is not registered", repo_id, from_snap);
    }
    if (str_eq(snap->status, "reclaimed")) {
        return fail_msg(error, error_len,
                        HOLO_OBJREF_ERR_VERSION_NOT_RETAINED,
                        "snapshot %s/%s is reclaimed", repo_id, from_snap);
    }
    if (!str_eq(snap->status, "committed")) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                        "snapshot %s/%s is not committed", repo_id, from_snap);
    }
    {
        const char *bad_pin = snapshot_pin_failure(reg, snap);
        if (bad_pin != NULL) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                            "snapshot %s pins %s to a digest that does not "
                            "match the registered logical space",
                            snap->id, bad_pin);
        }
    }
    if (src->introduced_count > 0 && !object_has_introduced(src, from_snap)) {
        return fail_msg(error, error_len,
                        HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION,
                        "source object %s is not present in snapshot %s", src_id,
                        from_snap);
    }
    if (src->has_unit) {
        const ObjUnit *u = find_unit(snap, src->unit);
        if (u == NULL) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION,
                            "source object's unit %s is not in snapshot %s",
                            src->unit, from_snap);
        }
        copy_str(gen, sizeof(gen), u->generation);
    } else {
        gen[0] = '\0';
    }
    if (src->introduced_count == 0 && src->has_unit &&
        !object_has_binding_for_generation(reg, src, gen)) {
        return fail_msg(error, error_len,
                        HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION,
                        "source object %s has no representation in generation %s",
                        src_id, gen);
    }
    src_binding = find_binding_c(reg, repo_id, src_id, spec->source_facet, gen);
    if (role_is_image(spec->source_facet) &&
        str_eq(snap->retention, "text-only")) {
        return fail_msg(error, error_len,
                        HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT,
                        "source image facet is not available in text-only "
                        "snapshot %s",
                        from_snap);
    }
    if (src_binding == NULL || !src_binding->has_content) {
        if (role_is_image(spec->source_facet)) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE,
                            "source image facet has no bytes in snapshot %s",
                            from_snap);
        }
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                        "source facet %s of %s has no representation in "
                        "snapshot %s",
                        spec->source_facet, src_id, from_snap);
    }

    /* introduced list: explicit or {from_snapshot}; from_snapshot must be in
     * it because the node starts existing at the promotion snapshot. */
    if (spec->introduced_count == 0) {
        introduced[intro_count++] = from_snap;
    } else {
        size_t k;
        for (k = 0; k < spec->introduced_count; k++) {
            const char *s = spec->introduced[k];
            char sid[R_SNAP];
            const ObjSnapshot *sn;
            int dup = 0;
            if (s == NULL) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "introduced snapshot %zu is null", k);
            }
            err = classify_snapshot_id(s, strlen(s), sid, sizeof(sid));
            if (err != HOLO_OBJREF_OK) {
                return fail_msg(error, error_len, err,
                                "introduced snapshot '%s' is not an identity",
                                s);
            }
            sn = find_snapshot_c(reg, repo_id, sid);
            if (sn == NULL) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_VERSION_NOT_FOUND,
                                "introduced snapshot %s/%s is not registered",
                                repo_id, sid);
            }
            if (src->has_unit) {
                const ObjUnit *u = find_unit(sn, src->unit);
                if (u == NULL || !str_eq(u->generation, gen)) {
                    return fail_msg(error, error_len,
                                    HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                    "introduced snapshot %s does not carry %s@%s",
                                    sid, src->unit, gen);
                }
            }
            for (j = 0; j < intro_count; j++) {
                if (str_eq(introduced[j], sid)) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                introduced[intro_count++] = s;
            }
        }
        {
            int includes_from = 0;
            for (j = 0; j < intro_count; j++) {
                if (str_eq(introduced[j], from_snap)) {
                    includes_from = 1;
                    break;
                }
            }
            if (!includes_from) {
                return fail_msg(error, error_len,
                                HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                                "introduced snapshots must include from_snapshot "
                                "%s",
                                from_snap);
            }
        }
    }

    /* Compare with an existing object if new_object is already registered. */
    existing = find_object(reg, repo_id, new_id);
    if (existing != NULL) {
        const ObjBinding *b;
        if (!existing->promoted || !str_eq(existing->pf_repo, repo_id) ||
            !str_eq(existing->pf_object, src_id) ||
            !str_eq(existing->pf_facet, spec->source_facet) ||
            !str_eq(existing->pf_snapshot, from_snap) ||
            !str_eq(existing->kind, kind) ||
            existing->has_unit != src->has_unit ||
            (src->has_unit && !str_eq(existing->unit, src->unit)) ||
            !existing->has_default ||
            !str_eq(existing->default_facet, spec->source_facet) ||
            existing->facet_count != 1 ||
            !str_eq(existing->facets[0].role, spec->source_facet)) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                            "object %s/%s is already registered differently",
                            repo_id, new_id);
        }
        b = find_binding_c(reg, repo_id, new_id, spec->source_facet, gen);
        if (b == NULL || !b->has_content ||
            !str_eq(b->content_sha, src_binding->content_sha) ||
            b->content_bytes != src_binding->content_bytes ||
            !str_eq(b->space_source, src_binding->space_source) ||
            b->has_span != src_binding->has_span ||
            (src_binding->has_span &&
             (b->span_start != src_binding->span_start ||
              b->span_end != src_binding->span_end)) ||
            b->width != src_binding->width || b->height != src_binding->height ||
            !str_eq(b->precision, src_binding->precision) ||
            b->page != src_binding->page || !str_eq(b->doc, src_binding->doc) ||
            !str_eq(b->region, src_binding->region) ||
            b->has_line_offset != src_binding->has_line_offset ||
            (src_binding->has_line_offset &&
             b->line_offset != src_binding->line_offset)) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                            "promoted node %s/%s no longer matches its source "
                            "facet",
                            repo_id, new_id);
        }
        if (existing->introduced_count + intro_count > MAX_INTRODUCED) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "promoted node exceeds the introduced-snapshot "
                            "limit");
        }
        edge = find_prov(reg, "promoted_from", repo_id, new_id,
                         spec->source_facet, repo_id, src_id,
                         spec->source_facet, from_snap);
        if (edge == NULL ||
            !str_eq(edge->to_sha, src_binding->content_sha)) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRY_CORRUPT,
                            "promoted node %s/%s has a missing or inconsistent "
                            "promoted_from edge",
                            repo_id, new_id);
        }
        if ((opref[0] != '\0' && edge->operation_ref[0] != '\0' &&
             !str_eq(opref, edge->operation_ref)) ||
            (rec_at[0] != '\0' && edge->recorded_at[0] != '\0' &&
             !str_eq(rec_at, edge->recorded_at)) ||
            (rec_by[0] != '\0' && edge->recorded_by[0] != '\0' &&
             !str_eq(rec_by, edge->recorded_by))) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                            "promoted node %s/%s already records different "
                            "provenance metadata",
                            repo_id, new_id);
        }
        fill_opref = opref[0] != '\0' && edge->operation_ref[0] == '\0';
        fill_rec_at = rec_at[0] != '\0' && edge->recorded_at[0] == '\0';
        fill_rec_by = rec_by[0] != '\0' && edge->recorded_by[0] == '\0';
    }

    err = pregrow_arrays(reg, &pending, 0, 0, 1, existing == NULL ? 1 : 0,
                         provenance_has(reg, "promoted_from", repo_id, new_id,
                                        spec->source_facet, repo_id, src_id,
                                        spec->source_facet, from_snap)
                             ? 0
                             : 1,
                         0);
    if (err != HOLO_OBJREF_OK) {
        pending_free(&pending);
        return fail_msg(error, error_len, err, "out of memory");
    }
    if (existing == NULL) {
        ObjObject *o = &reg->objects[reg->object_count];
        memset(o, 0, sizeof(*o));
        copy_str(o->repo, sizeof(o->repo), repo_id);
        copy_str(o->object, sizeof(o->object), new_id);
        copy_str(o->kind, sizeof(o->kind), kind);
        o->has_unit = src->has_unit;
        if (src->has_unit) {
            copy_str(o->unit, sizeof(o->unit), src->unit);
        }
        o->has_default = 1;
        copy_str(o->default_facet, sizeof(o->default_facet),
                 spec->source_facet);
        copy_str(o->facets[0].role, sizeof(o->facets[0].role),
                 spec->source_facet);
        copy_str(o->facets[0].media, sizeof(o->facets[0].media),
                 role_default_media(spec->source_facet));
        o->facet_count = 1;
        for (i = 0; i < intro_count; i++) {
            copy_str(o->introduced[i], sizeof(o->introduced[i]), introduced[i]);
        }
        o->introduced_count = intro_count;
        o->promoted = 1;
        copy_str(o->pf_repo, sizeof(o->pf_repo), repo_id);
        copy_str(o->pf_object, sizeof(o->pf_object), src_id);
        copy_str(o->pf_facet, sizeof(o->pf_facet), spec->source_facet);
        copy_str(o->pf_snapshot, sizeof(o->pf_snapshot), from_snap);
        reg->object_count++;
    } else {
        for (i = 0; i < intro_count; i++) {
            if (!object_has_introduced(existing, introduced[i])) {
                copy_str(existing->introduced[existing->introduced_count],
                         sizeof(existing->introduced[existing->introduced_count]),
                         introduced[i]);
                existing->introduced_count++;
            }
        }
    }
    if (find_binding(reg, repo_id, new_id, spec->source_facet, gen) == NULL) {
        new_binding = &reg->bindings[reg->binding_count];
        *new_binding = *src_binding;
        copy_str(new_binding->repo, sizeof(new_binding->repo), repo_id);
        copy_str(new_binding->object, sizeof(new_binding->object), new_id);
        copy_str(new_binding->facet, sizeof(new_binding->facet),
                 spec->source_facet);
        reg->binding_count++;
    }
    edge = find_prov(reg, "promoted_from", repo_id, new_id,
                     spec->source_facet, repo_id, src_id, spec->source_facet,
                     from_snap);
    if (edge == NULL) {
        ObjProv *p = &reg->provenance[reg->provenance_count];
        memset(p, 0, sizeof(*p));
        copy_str(p->kind, sizeof(p->kind), "promoted_from");
        copy_str(p->from_repo, sizeof(p->from_repo), repo_id);
        copy_str(p->from_object, sizeof(p->from_object), new_id);
        copy_str(p->from_facet, sizeof(p->from_facet), spec->source_facet);
        copy_str(p->to_repo, sizeof(p->to_repo), repo_id);
        copy_str(p->to_object, sizeof(p->to_object), src_id);
        copy_str(p->to_facet, sizeof(p->to_facet), spec->source_facet);
        copy_str(p->snapshot, sizeof(p->snapshot), from_snap);
        copy_str(p->to_sha, sizeof(p->to_sha), src_binding->content_sha);
        copy_str(p->operation_ref, sizeof(p->operation_ref), opref);
        copy_str(p->recorded_at, sizeof(p->recorded_at), rec_at);
        copy_str(p->recorded_by, sizeof(p->recorded_by), rec_by);
        reg->provenance_count++;
    } else {
        if (fill_opref) {
            copy_str(edge->operation_ref, sizeof(edge->operation_ref), opref);
        }
        if (fill_rec_at) {
            copy_str(edge->recorded_at, sizeof(edge->recorded_at), rec_at);
        }
        if (fill_rec_by) {
            copy_str(edge->recorded_by, sizeof(edge->recorded_by), rec_by);
        }
    }
    err = registry_commit(reg, &pending, error, error_len);
    pending_free(&pending);
    return err;
}

HoloObjRefError holo_objref_add_introduced(HoloObjRefRegistry *reg,
                                           const char *repo,
                                           const char *object,
                                           const char *snapshot, char *error,
                                           size_t error_len) {
    char repo_id[R_REPO];
    char object_id[R_OBJ];
    char snap_id[R_SNAP];
    ObjObject *o;
    const ObjSnapshot *s;
    PendingSet pending;
    HoloObjRefError err;
    size_t i;
    int generation_ok = 0;

    if (reg == NULL || repo == NULL || object == NULL || snapshot == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "repo, object and snapshot are required");
    }
    err = classify_repo(repo, strlen(repo), repo_id, sizeof(repo_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "repo '%s' is not an identity",
                        repo);
    }
    err = classify_object(object, strlen(object), object_id,
                          sizeof(object_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "object '%s' is not an identity",
                        object);
    }
    err = classify_snapshot_id(snapshot, strlen(snapshot), snap_id,
                               sizeof(snap_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err,
                        "snapshot '%s' is not an identity", snapshot);
    }
    o = find_object(reg, repo_id, object_id);
    if (o == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_OBJECT_NOT_FOUND,
                        "object %s/%s is not registered", repo_id, object_id);
    }
    if (!o->promoted && o->introduced_count == 0) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "object %s/%s is a base object whose membership is "
                        "derived from its bindings; pass an explicit introduced "
                        "list at registration instead of adding one snapshot",
                        repo_id, object_id);
    }
    s = find_snapshot_c(reg, repo_id, snap_id);
    if (s == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_VERSION_NOT_FOUND,
                        "snapshot %s/%s is not registered", repo_id, snap_id);
    }
    if (object_has_introduced(o, snap_id)) {
        return HOLO_OBJREF_OK;
    }
    if (o->has_unit) {
        const ObjUnit *u = find_unit(s, o->unit);
        if (u == NULL) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "snapshot %s does not contain unit %s", snap_id,
                            o->unit);
        }
        for (i = 0; i < reg->binding_count; i++) {
            if (str_eq(reg->bindings[i].repo, o->repo) &&
                str_eq(reg->bindings[i].object, o->object) &&
                str_eq(reg->bindings[i].generation, u->generation)) {
                generation_ok = 1;
                break;
            }
        }
        if (!generation_ok) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "object %s has no representation bound to %s@%s",
                            object_id, o->unit, u->generation);
        }
    }
    if (o->introduced_count >= MAX_INTRODUCED) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "object %s exceeds the introduced-snapshot limit",
                        object_id);
    }
    memset(&pending, 0, sizeof(pending));
    copy_str(o->introduced[o->introduced_count],
             sizeof(o->introduced[o->introduced_count]), snap_id);
    o->introduced_count++;
    return registry_commit(reg, &pending, error, error_len);
}

/* ------------------------------------------------------------------------- */
/* Annotations                                                               */
/* ------------------------------------------------------------------------- */
HoloObjRefError holo_objref_annotation_set(HoloObjRefRegistry *reg,
                                           const char *repo, const char *object,
                                           const char *key, const char *value,
                                           char *error, size_t error_len) {
    char repo_id[R_REPO];
    char object_id[R_OBJ];
    ObjObject *o;
    PendingSet pending;
    HoloObjRefError err;
    size_t i;
    size_t value_len = 0;

    if (reg == NULL || repo == NULL || object == NULL || key == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "repo, object and annotation key are required");
    }
    err = classify_repo(repo, strlen(repo), repo_id, sizeof(repo_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "repo '%s' is not an identity",
                        repo);
    }
    err = classify_object(object, strlen(object), object_id,
                          sizeof(object_id));
    if (err != HOLO_OBJREF_OK) {
        return fail_msg(error, error_len, err, "object '%s' is not an identity",
                        object);
    }
    if (!is_token_cstr(key, 64)) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "annotation key '%s' is not a valid token", key);
    }
    if (value != NULL) {
        value_len = strlen(value);
        if (value_len >= R_ANNOT_VAL ||
            !utf8_valid((const unsigned char *)value, value_len)) {
            return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                            "annotation value must be UTF-8 of at most %d bytes",
                            R_ANNOT_VAL - 1);
        }
    }
    o = find_object(reg, repo_id, object_id);
    if (o == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_OBJECT_NOT_FOUND,
                        "object %s/%s is not registered", repo_id, object_id);
    }
    memset(&pending, 0, sizeof(pending));
    for (i = 0; i < o->annotation_count; i++) {
        if (str_eq(o->annotations[i].key, key)) {
            if (value == NULL) {
                size_t k;
                for (k = i + 1; k < o->annotation_count; k++) {
                    o->annotations[k - 1] = o->annotations[k];
                }
                o->annotation_count--;
                return registry_commit(reg, &pending, error, error_len);
            }
            if (str_eq(o->annotations[i].value, value)) {
                return HOLO_OBJREF_OK;
            }
            copy_str(o->annotations[i].value, sizeof(o->annotations[i].value),
                     value);
            return registry_commit(reg, &pending, error, error_len);
        }
    }
    if (value == NULL) {
        return HOLO_OBJREF_OK;
    }
    if (o->annotation_count >= MAX_ANNOTATIONS) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "object %s/%s exceeds the annotation limit",
                        repo_id, object_id);
    }
    copy_str(o->annotations[o->annotation_count].key,
             sizeof(o->annotations[o->annotation_count].key), key);
    copy_str(o->annotations[o->annotation_count].value,
             sizeof(o->annotations[o->annotation_count].value), value);
    o->annotation_count++;
    return registry_commit(reg, &pending, error, error_len);
}

/* ------------------------------------------------------------------------- */
/* Reference structural validation (K1 §2, §3.2 step 1)                      */
/* ------------------------------------------------------------------------- */
typedef struct {
    char repo[R_REPO];
    char object[R_OBJ];
    int version_kind; /* 1 snapshot, 2 generation */
    char snapshot[R_SNAP];
    char unit[R_UNIT];
    char generation[R_GEN];
    int has_facet;
    char facet[R_ROLE];
    int has_selector;
    int selector_kind; /* 1 utf8-bytes, 2 rect-px */
    long long start;
    long long end;
    long long x;
    long long y;
    long long w;
    long long h;
    char precision[16];
    int has_check;
    char check[R_SHA];
} ParsedRef;

static HoloObjRefError vfail(char *detail, size_t detail_len,
                             HoloObjRefError err, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(detail, detail_len, fmt, ap);
    va_end(ap);
    return err;
}

static int is_jstr(const HoloJsonValue *v) {
    return v != NULL && holo_json_type(v) == HOLO_JSON_STRING;
}

static int is_jobj(const HoloJsonValue *v) {
    return v != NULL && holo_json_type(v) == HOLO_JSON_OBJECT;
}

static int is_jint(const HoloJsonValue *v) {
    return v != NULL && holo_json_type(v) == HOLO_JSON_INTEGER;
}

/* Forbidden version.kind tenant (K1 §2.2(4), §11.1): a dedicated identity
 * error, checked before field/unknown checks.  `selector` selects the
 * selector-kind table (same values, same codes). */
static HoloObjRefError forbidden_identity_kind(const char *s, size_t n) {
    if (mem_eq(s, n, "volume")) {
        return HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY;
    }
    if (mem_eq(s, n, "part")) {
        return HOLO_OBJREF_ERR_PART_NOT_IDENTITY;
    }
    if (mem_eq(s, n, "path")) {
        return HOLO_OBJREF_ERR_PATH_NOT_IDENTITY;
    }
    if (mem_eq(s, n, "url")) {
        return HOLO_OBJREF_ERR_URL_NOT_IDENTITY;
    }
    if (mem_eq(s, n, "cursor")) {
        return HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY;
    }
    if (mem_eq(s, n, "current") || mem_eq(s, n, "latest") ||
        mem_eq(s, n, "fallback")) {
        return HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN;
    }
    return HOLO_OBJREF_OK;
}

static HoloObjRefError validate_ref_json(const HoloJsonValue *root,
                                         ParsedRef *ref, char *detail,
                                         size_t detail_len) {
    const HoloJsonValue *v;
    const char *s;
    size_t n = 0;
    HoloObjRefError err;

    memset(ref, 0, sizeof(*ref));
    if (!is_jobj(root)) {
        return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                     "reference must be a JSON object");
    }
    /* 1. format */
    v = holo_json_get(root, "format");
    if (v == NULL || !is_jstr(v)) {
        return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_FORMAT_INVALID,
                     "format is required and must be a string");
    }
    s = holo_json_get_string(v, &n);
    if (s == NULL || !mem_eq(s, n, HOLO_OBJREF_REF_FORMAT)) {
        return vfail(detail, detail_len, HOLO_OBJREF_ERR_UNKNOWN_REF_VERSION,
                     "unsupported reference format (want %s)",
                     HOLO_OBJREF_REF_FORMAT);
    }
    /* required identity fields (in order repo, object, version) */
    {
        static const char *const req[] = {"repo", "object", "version"};
        size_t i;
        for (i = 0; i < 3; i++) {
            if (holo_json_get(root, req[i]) == NULL) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                             "%s is required", req[i]);
            }
        }
    }
    /* 2. identity classification: forbidden forms beat unknown fields */
    v = holo_json_get(root, "repo");
    if (!is_jstr(v)) {
        return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                     "repo must be a string");
    }
    s = holo_json_get_string(v, &n);
    err = classify_repo(s, n, ref->repo, sizeof(ref->repo));
    if (err != HOLO_OBJREF_OK) {
        return vfail(detail, detail_len, err,
                     "repo is not a valid repository identity");
    }
    v = holo_json_get(root, "object");
    if (!is_jstr(v)) {
        return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                     "object must be a string");
    }
    s = holo_json_get_string(v, &n);
    err = classify_object(s, n, ref->object, sizeof(ref->object));
    if (err != HOLO_OBJREF_OK) {
        return vfail(detail, detail_len, err,
                     "object is not a valid object identity");
    }
    /* version */
    v = holo_json_get(root, "version");
    if (!is_jobj(v)) {
        return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                     "version must be an object");
    }
    {
        const HoloJsonValue *kindv = holo_json_get(v, "kind");
        const char *kind;
        size_t klen = 0;
        int is_snapshot;
        if (kindv == NULL) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                         "version.kind is required");
        }
        if (!is_jstr(kindv)) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                         "version.kind must be a string");
        }
        kind = holo_json_get_string(kindv, &klen);
        err = forbidden_identity_kind(kind, klen);
        if (err != HOLO_OBJREF_OK) {
            return vfail(detail, detail_len, err,
                         "version.kind is a forbidden identity form");
        }
        is_snapshot = mem_eq(kind, klen, "snapshot");
        if (!is_snapshot && !mem_eq(kind, klen, "generation")) {
            return vfail(detail, detail_len,
                         HOLO_OBJREF_ERR_VERSION_KIND_FORBIDDEN,
                         "version.kind must be snapshot or generation");
        }
        {
            static const char *const snap_keys[] = {"kind", "id"};
            static const char *const gen_keys[] = {"kind", "unit",
                                                   "generation"};
            const char *const *allowed = is_snapshot ? snap_keys : gen_keys;
            size_t allowed_n = is_snapshot ? 2 : 3;
            size_t i;
            for (i = 0; i < holo_json_size(v); i++) {
                const char *k = holo_json_key(v, i);
                size_t j;
                int ok = 0;
                for (j = 0; j < allowed_n; j++) {
                    if (strcmp(k, allowed[j]) == 0) {
                        ok = 1;
                        break;
                    }
                }
                if (!ok) {
                    return vfail(detail, detail_len,
                                 HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN,
                                 "unknown version field '%s'", k);
                }
            }
        }
        if (is_snapshot) {
            if (holo_json_get(v, "id") == NULL) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                             "version.id is required");
            }
            v = holo_json_get(v, "id");
            if (!is_jstr(v)) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                             "version.id must be a string");
            }
            s = holo_json_get_string(v, &n);
            err = classify_snapshot_id(s, n, ref->snapshot,
                                       sizeof(ref->snapshot));
            if (err != HOLO_OBJREF_OK) {
                return vfail(detail, detail_len, err,
                             "snapshot id is not a valid version identity");
            }
            ref->version_kind = 1;
        } else {
            const HoloJsonValue *unitv = holo_json_get(v, "unit");
            const HoloJsonValue *genv = holo_json_get(v, "generation");
            if (unitv == NULL || genv == NULL) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                             "version.unit and version.generation are required");
            }
            if (!is_jstr(unitv) || !is_jstr(genv)) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                             "version.unit and version.generation must be "
                             "strings");
            }
            s = holo_json_get_string(genv, &n);
            err = classify_generation(s, n, ref->generation,
                                      sizeof(ref->generation));
            if (err != HOLO_OBJREF_OK) {
                return vfail(detail, detail_len, err,
                             "generation is not a valid version identity");
            }
            s = holo_json_get_string(unitv, &n);
            if (!match_lower_ident(s, n, 64)) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_UNIT_UNKNOWN,
                             "unit is not a valid unit id");
            }
            if (copy_n(ref->unit, sizeof(ref->unit), s, n) != 0) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_UNIT_UNKNOWN,
                             "unit is not a valid unit id");
            }
            ref->version_kind = 2;
        }
    }
    /* 3. top-level unknown fields (after identity guards) */
    {
        static const char *const keys[] = {"format", "repo",   "object",
                                           "version", "facet", "selector",
                                           "check"};
        if (!mj_only_keys(root, keys, 7)) {
            size_t i;
            for (i = 0; i < holo_json_size(root); i++) {
                const char *k = holo_json_key(root, i);
                size_t j;
                int ok = 0;
                for (j = 0; j < 7; j++) {
                    if (strcmp(k, keys[j]) == 0) {
                        ok = 1;
                        break;
                    }
                }
                if (!ok) {
                    return vfail(detail, detail_len,
                                 HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN,
                                 "unknown reference field '%s'", k);
                }
            }
        }
    }
    /* 4. facet */
    v = holo_json_get(root, "facet");
    if (v != NULL) {
        static const char *const keys[] = {"role", "media"};
        const HoloJsonValue *role;
        if (!is_jobj(v)) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                         "facet must be an object");
        }
        role = holo_json_get(v, "role");
        if (role == NULL) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                         "facet.role is required");
        }
        if (!mj_only_keys(v, keys, 2)) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN,
                         "unknown facet field");
        }
        if (!is_jstr(role)) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                         "facet.role must be a string");
        }
        s = holo_json_get_string(role, &n);
        {
            const char *media_default = NULL;
            if (mem_eq(s, n, "ocr-text") || mem_eq(s, n, "text-file") ||
                mem_eq(s, n, "note")) {
                media_default = "text/plain; charset=utf-8";
            } else if (mem_eq(s, n, "region-image") ||
                       mem_eq(s, n, "page-image") ||
                       mem_eq(s, n, "enhanced-image")) {
                media_default = "image/rgb888";
            }
            if (media_default == NULL) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_FACET_ROLE_UNSUPPORTED,
                             "facet.role is not a v1 role");
            }
            {
                const HoloJsonValue *mv = holo_json_get(v, "media");
                if (mv != NULL) {
                    const char *ms;
                    size_t mn = 0;
                    if (!is_jstr(mv)) {
                        return vfail(detail, detail_len,
                                     HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                                     "facet.media must be a string");
                    }
                    ms = holo_json_get_string(mv, &mn);
                    if (!mem_eq(ms, mn, media_default)) {
                        return vfail(detail, detail_len,
                                     HOLO_OBJREF_ERR_FACET_MEDIA_MISMATCH,
                                     "facet.media does not match facet.role");
                    }
                }
            }
            if (copy_n(ref->facet, sizeof(ref->facet), s, n) != 0) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_FACET_ROLE_UNSUPPORTED,
                             "facet.role is not a v1 role");
            }
            ref->has_facet = 1;
        }
    }
    /* 5. selector */
    v = holo_json_get(root, "selector");
    if (v != NULL) {
        static const char *const utf8_keys[] = {"kind", "start", "end"};
        static const char *const rect_keys[] = {"kind",  "x",     "y",
                                                "w",     "h",     "precision",
                                                "space"};
        const HoloJsonValue *kindv;
        const char *kind;
        size_t klen = 0;
        if (!is_jobj(v)) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                         "selector must be an object");
        }
        kindv = holo_json_get(v, "kind");
        if (kindv == NULL) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                         "selector.kind is required");
        }
        if (!is_jstr(kindv)) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                         "selector.kind must be a string");
        }
        kind = holo_json_get_string(kindv, &klen);
        err = forbidden_identity_kind(kind, klen);
        if (err != HOLO_OBJREF_OK) {
            return vfail(detail, detail_len, err,
                         "selector.kind is a forbidden identity form");
        }
        if (!mem_eq(kind, klen, "utf8-bytes") &&
            !mem_eq(kind, klen, "rect-px")) {
            return vfail(detail, detail_len,
                         HOLO_OBJREF_ERR_SELECTOR_KIND_UNSUPPORTED,
                         "selector.kind is not a v1 selector");
        }
        if (!mj_only_keys(v, mem_eq(kind, klen, "utf8-bytes") ? utf8_keys
                                                              : rect_keys,
                          mem_eq(kind, klen, "utf8-bytes") ? 3u : 7u)) {
            size_t i;
            const char *const *allowed =
                mem_eq(kind, klen, "utf8-bytes") ? utf8_keys : rect_keys;
            size_t allowed_n = mem_eq(kind, klen, "utf8-bytes") ? 3u : 7u;
            for (i = 0; i < holo_json_size(v); i++) {
                const char *k = holo_json_key(v, i);
                size_t j;
                int ok = 0;
                for (j = 0; j < allowed_n; j++) {
                    if (strcmp(k, allowed[j]) == 0) {
                        ok = 1;
                        break;
                    }
                }
                if (!ok) {
                    return vfail(detail, detail_len,
                                 HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN,
                                 "unknown selector field '%s'", k);
                }
            }
        }
        if (mem_eq(kind, klen, "utf8-bytes")) {
            const HoloJsonValue *sv = holo_json_get(v, "start");
            const HoloJsonValue *ev = holo_json_get(v, "end");
            if (sv == NULL) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                             "selector.start is required");
            }
            if (!is_jint(sv) || !holo_json_get_integer(sv, &ref->start)) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                             "selector.start must be an integer");
            }
            if (ev == NULL) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                             "selector.end is required");
            }
            if (!is_jint(ev) || !holo_json_get_integer(ev, &ref->end)) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                             "selector.end must be an integer");
            }
            if (ref->start < 0 || ref->end < 0 || ref->start >= ref->end) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_BYTE_RANGE_INVALID,
                             "utf8-bytes needs 0 <= start < end");
            }
            ref->selector_kind = 1;
        } else {
            const char *names[4] = {"x", "y", "w", "h"};
            long long *outs[4];
            size_t i;
            const HoloJsonValue *pv;
            const char *ps;
            size_t pn = 0;
            outs[0] = &ref->x;
            outs[1] = &ref->y;
            outs[2] = &ref->w;
            outs[3] = &ref->h;
            pv = holo_json_get(v, "precision");
            if (pv == NULL) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_PRECISION_REQUIRED,
                             "rect-px requires precision");
            }
            for (i = 0; i < 4; i++) {
                const HoloJsonValue *fv = holo_json_get(v, names[i]);
                if (fv == NULL) {
                    return vfail(detail, detail_len,
                                 HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                                 "selector.%s is required", names[i]);
                }
                if (!is_jint(fv) || !holo_json_get_integer(fv, outs[i])) {
                    return vfail(detail, detail_len,
                                 HOLO_OBJREF_ERR_RECT_INVALID,
                                 "selector.%s must be an integer", names[i]);
                }
            }
            if (!is_jstr(pv)) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                             "selector.precision must be a string");
            }
            ps = holo_json_get_string(pv, &pn);
            if (!mem_eq(ps, pn, "block") && !mem_eq(ps, pn, "line") &&
                !mem_eq(ps, pn, "word") && !mem_eq(ps, pn, "char")) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_PRECISION_NOT_AVAILABLE,
                             "unknown precision");
            }
            if (copy_n(ref->precision, sizeof(ref->precision), ps, pn) != 0) {
                return vfail(detail, detail_len,
                             HOLO_OBJREF_ERR_PRECISION_NOT_AVAILABLE,
                             "unknown precision");
            }
            {
                const HoloJsonValue *spv = holo_json_get(v, "space");
                if (spv != NULL) {
                    const char *ss;
                    size_t sn = 0;
                    if (!is_jstr(spv)) {
                        return vfail(detail, detail_len,
                                     HOLO_OBJREF_ERR_COORDINATE_SPACE_INVALID,
                                     "coordinate space must be page-image");
                    }
                    ss = holo_json_get_string(spv, &sn);
                    if (!mem_eq(ss, sn, "page-image")) {
                        return vfail(detail, detail_len,
                                     HOLO_OBJREF_ERR_COORDINATE_SPACE_INVALID,
                                     "coordinate space must be page-image");
                    }
                }
            }
            if (ref->x < 0 || ref->y < 0 || ref->w <= 0 || ref->h <= 0) {
                return vfail(detail, detail_len, HOLO_OBJREF_ERR_RECT_INVALID,
                             "rect needs x,y>=0 and w,h>0");
            }
            ref->selector_kind = 2;
        }
        ref->has_selector = 1;
    }
    /* 6. check */
    v = holo_json_get(root, "check");
    if (v != NULL) {
        static const char *const keys[] = {"content_sha256"};
        const HoloJsonValue *cv;
        if (!is_jobj(v)) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                         "check must be an object");
        }
        if (!mj_only_keys(v, keys, 1)) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN,
                         "unknown check field");
        }
        cv = holo_json_get(v, "content_sha256");
        if (cv == NULL) {
            return vfail(detail, detail_len, HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,
                         "check.content_sha256 is required");
        }
        if (!is_jstr(cv)) {
            return vfail(detail, detail_len,
                         HOLO_OBJREF_ERR_DIGEST_FORMAT_INVALID,
                         "check.content_sha256 must be 64 lowercase hex");
        }
        s = holo_json_get_string(cv, &n);
        if (!match_sha64(s, n)) {
            return vfail(detail, detail_len,
                         HOLO_OBJREF_ERR_DIGEST_FORMAT_INVALID,
                         "check.content_sha256 must be 64 lowercase hex");
        }
        copy_n(ref->check, sizeof(ref->check), s, n);
        ref->has_check = 1;
    }
    return HOLO_OBJREF_OK;
}

/* ------------------------------------------------------------------------- */
/* Resolve                                                                   */
/* ------------------------------------------------------------------------- */
static HoloObjRefError rfail(HoloObjRefResult *result, char *error,
                             size_t error_len, HoloObjRefError err,
                             const char *fmt, ...) {
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    result->error = err;
    result->outcome = holo_objref_error_outcome(err);
    snprintf(result->error_name, sizeof(result->error_name), "%s",
             holo_objref_error_name(err));
    snprintf(result->error_detail, sizeof(result->error_detail), "%s", msg);
    if (error != NULL && error_len > 0) {
        snprintf(error, error_len, "%s", msg);
    }
    return err;
}

static void set_result_mapping(HoloObjRefResult *res, long long page,
                               const char *doc, const char *region,
                               int has_line, long long line_off) {
    res->has_mapping = mapping_present(page, doc, region, has_line);
    res->page = page > 0 ? page : 0;
    copy_str(res->doc, sizeof(res->doc), doc != NULL ? doc : "");
    copy_str(res->region, sizeof(res->region), region != NULL ? region : "");
    res->has_line_offset = has_line;
    res->line_offset = has_line ? line_off : 0;
}

static int binding_mapping(const ObjBinding *b) {
    return mapping_present(b->page, b->doc, b->region, b->has_line_offset);
}

/* Verifies every non-empty source pin of the snapshot against the logical
 * spaces registered for the snapshot's unit@generation pairs.  A pin whose
 * source has no registered space is not verifiable here: any read that needs
 * that space fails SNAPSHOT_CORRUPT when the space lookup misses, and image
 * facets never read a byte space.  Returns the failing source name, or NULL. */
static const char *snapshot_pin_failure(const HoloObjRefRegistry *reg,
                                        const ObjSnapshot *snap) {
    size_t i, j;
    for (i = 0; i < snap->pin_count; i++) {
        const ObjPin *pin = &snap->pins[i];
        if (pin->sha[0] == '\0') {
            continue;
        }
        for (j = 0; j < snap->unit_count; j++) {
            const ObjSpace *sp =
                find_space_c(reg, snap->repo, snap->units[j].unit, pin->source,
                             snap->units[j].generation);
            if (sp != NULL && !str_eq(sp->sha, pin->sha)) {
                return pin->source;
            }
        }
    }
    return NULL;
}

HoloObjRefError holo_objref_resolve(const HoloObjRefRegistry *reg,
                                    const char *ref_json,
                                    HoloObjRefResult *result, char *error,
                                    size_t error_len) {
    char detail[256] = {0};
    char jerr[160] = {0};
    HoloJson *doc = NULL;
    ParsedRef ref;
    const ObjRepo *repo;
    const ObjSnapshot *snap = NULL;
    const ObjObject *obj = NULL;
    const ObjBinding *binding = NULL;
    const ObjSpace *space = NULL;
    const ObjUnit *unit = NULL;
    const ObjPin *pin = NULL;
    char resolved_snap[R_SNAP] = {0};
    char resolved_gen[R_GEN] = {0};
    const char *role = NULL;
    int is_text = 0;
    int is_image = 0;
    int shared_space = 0;
    unsigned char *content = NULL;
    size_t content_len = 0;
    char content_sha[R_SHA] = {0};
    unsigned char *space_data = NULL;
    size_t space_len = 0;
    int space_owned = 0;
    unsigned char *selected = NULL;
    size_t selected_len = 0;
    char selected_sha[R_SHA] = {0};
    long long span_start = 0, span_end = 0;
    int has_span = 0;
    HoloObjRefError err;

    if (result != NULL) {
        memset(result, 0, sizeof(*result));
    }
    if (reg == NULL || ref_json == NULL || result == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "registry, reference JSON and result are required");
    }
    result->outcome = HOLO_OBJREF_OUTCOME_REJECTED;
    result->error = HOLO_OBJREF_ERR_REF_TYPE_INVALID;
    copy_str(result->error_name, sizeof(result->error_name),
             holo_objref_error_name(HOLO_OBJREF_ERR_REF_TYPE_INVALID));

    doc = holo_json_parse(ref_json, strlen(ref_json), jerr, sizeof(jerr));
    if (doc == NULL) {
        /* holo-json rejects floating point/exponent numbers and duplicate keys;
         * K1 has no syntax code, so an unparseable reference is REF_TYPE_INVALID
         * (see the mapping table in evidence/A02/result.md). */
        return rfail(result, error, error_len,
                     HOLO_OBJREF_ERR_REF_TYPE_INVALID,
                     "reference is not valid JSON: %s", jerr);
    }
    err = validate_ref_json(holo_json_root(doc), &ref, detail, sizeof(detail));
    holo_json_free(doc);
    doc = NULL;
    if (err != HOLO_OBJREF_OK) {
        return rfail(result, error, error_len, err, "%s", detail);
    }

    /* Common identity fields for diagnostics/results. */
    copy_str(result->repo, sizeof(result->repo), ref.repo);
    copy_str(result->object, sizeof(result->object), ref.object);

#define RFAIL(err_, ...)                                                      \
    do {                                                                      \
        free(content);                                                        \
        if (space_owned) {                                                    \
            free(space_data);                                                 \
        }                                                                     \
        free(selected);                                                       \
        return rfail(result, error, error_len, err_, __VA_ARGS__);            \
    } while (0)

    /* ---- repo availability ---- */
    repo = find_repo_c(reg, ref.repo);
    if (repo == NULL) {
        RFAIL(HOLO_OBJREF_ERR_REPO_UNKNOWN, "repo %s is not registered",
              ref.repo);
    }
    if (str_eq(repo->kind, "external") && str_eq(repo->status, "offline")) {
        RFAIL(HOLO_OBJREF_ERR_EXTERNAL_REPO_OFFLINE,
              "external repo %s is offline", ref.repo);
    }
    if (!str_eq(repo->status, "mounted")) {
        RFAIL(HOLO_OBJREF_ERR_REPO_NOT_MOUNTED, "repo %s is not mounted",
              ref.repo);
    }

    /* ---- version pin ---- */
    if (ref.version_kind == 1) {
        snap = find_snapshot_c(reg, ref.repo, ref.snapshot);
        if (snap == NULL) {
            RFAIL(HOLO_OBJREF_ERR_VERSION_NOT_FOUND,
                  "snapshot %s/%s is not registered", ref.repo, ref.snapshot);
        }
        if (str_eq(snap->status, "reclaimed")) {
            RFAIL(HOLO_OBJREF_ERR_VERSION_NOT_RETAINED,
                  "snapshot %s/%s was reclaimed", ref.repo, ref.snapshot);
        }
        if (!str_eq(snap->status, "committed")) {
            RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                  "snapshot %s/%s is not committed", ref.repo, ref.snapshot);
        }
        copy_str(resolved_snap, sizeof(resolved_snap), snap->id);
    } else {
        if (repo->mounted[0] == '\0') {
            RFAIL(HOLO_OBJREF_ERR_VERSION_NOT_FOUND,
                  "repo %s has no mounted snapshot for a generation pin",
                  ref.repo);
        }
        snap = find_snapshot_c(reg, ref.repo, repo->mounted);
        if (snap == NULL) {
            RFAIL(HOLO_OBJREF_ERR_VERSION_NOT_FOUND,
                  "mounted snapshot %s/%s is not registered", ref.repo,
                  repo->mounted);
        }
        if (str_eq(snap->status, "reclaimed")) {
            RFAIL(HOLO_OBJREF_ERR_VERSION_NOT_RETAINED,
                  "mounted snapshot %s/%s was reclaimed", ref.repo,
                  repo->mounted);
        }
        if (!str_eq(snap->status, "committed")) {
            RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                  "mounted snapshot %s/%s is not committed", ref.repo,
                  repo->mounted);
        }
        unit = find_unit(snap, ref.unit);
        if (unit == NULL) {
            RFAIL(HOLO_OBJREF_ERR_UNIT_UNKNOWN,
                  "unit %s is not present in mounted snapshot %s", ref.unit,
                  snap->id);
        }
        if (!str_eq(unit->generation, ref.generation)) {
            RFAIL(HOLO_OBJREF_ERR_VERSION_NOT_FOUND,
                  "mounted snapshot %s has %s@%s, not %s", snap->id, ref.unit,
                  unit->generation, ref.generation);
        }
        copy_str(resolved_snap, sizeof(resolved_snap), snap->id);
    }
    copy_str(result->resolved_snapshot, sizeof(result->resolved_snapshot),
             resolved_snap);
    {
        const char *bad_pin = snapshot_pin_failure(reg, snap);
        if (bad_pin != NULL) {
            RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                  "snapshot %s pins %s to a digest that does not match the "
                  "registered logical space",
                  snap->id, bad_pin);
        }
    }

    /* ---- object and version membership ---- */
    obj = find_object_c(reg, ref.repo, ref.object);
    if (obj == NULL) {
        RFAIL(HOLO_OBJREF_ERR_OBJECT_NOT_FOUND,
              "object %s/%s is not registered", ref.repo, ref.object);
    }
    if (obj->has_unit) {
        copy_str(result->unit, sizeof(result->unit), obj->unit);
        unit = find_unit(snap, obj->unit);
        if (unit == NULL) {
            RFAIL(HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION,
                  "object unit %s is not part of snapshot %s", obj->unit,
                  snap->id);
        }
        copy_str(resolved_gen, sizeof(resolved_gen), unit->generation);
    } else {
        resolved_gen[0] = '\0';
    }
    copy_str(result->resolved_generation, sizeof(result->resolved_generation),
             resolved_gen);
    if (obj->introduced_count > 0) {
        if (!object_has_introduced(obj, resolved_snap)) {
            RFAIL(HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION,
                  "object %s is not present in snapshot %s", obj->object,
                  resolved_snap);
        }
    } else if (obj->has_unit) {
        if (!object_has_binding_for_generation(reg, obj, resolved_gen)) {
            RFAIL(HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION,
                  "object %s has no representation in generation %s",
                  obj->object, resolved_gen);
        }
    }

    /* ---- facet selection ---- */
    if (ref.has_facet) {
        role = ref.facet;
    } else if (obj->has_default) {
        role = obj->default_facet;
    } else if (obj->facet_count == 1) {
        role = obj->facets[0].role;
    } else {
        RFAIL(HOLO_OBJREF_ERR_FACET_REQUIRED,
              "object %s has multiple facets and no default", obj->object);
    }
    if (!object_has_facet(obj, role)) {
        RFAIL(HOLO_OBJREF_ERR_FACET_NOT_FOUND,
              "facet %s is not present on object %s", role, obj->object);
    }
    copy_str(result->facet, sizeof(result->facet), role);
    is_text = role_is_text(role);
    is_image = role_is_image(role);

    /* ---- representation bytes / availability ---- */
    if (is_image && str_eq(snap->retention, "text-only")) {
        RFAIL(HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT,
              "snapshot %s is a text-only variant; image facet %s is not "
              "available",
              snap->id, role);
    }
    binding = find_binding_c(reg, ref.repo, ref.object, role, resolved_gen);
    if (binding == NULL) {
        if (is_image) {
            RFAIL(HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE,
                  "image facet %s has no bytes in snapshot %s", role, snap->id);
        }
        RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
              "facet %s of %s has no representation bound to generation %s",
              role, obj->object, resolved_gen);
    }
    if (!binding->has_content) {
        if (is_image) {
            RFAIL(HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE,
                  "image facet %s has no bytes in snapshot %s", role, snap->id);
        }
        RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
              "facet %s of %s has no content in generation %s", role,
              obj->object, resolved_gen);
    }
    shared_space = binding->space_source[0] != '\0';

    if (is_text) {
        if (shared_space) {
            space = find_space_c(reg, ref.repo,
                                 obj->has_unit ? obj->unit : "", binding->space_source,
                                 resolved_gen);
            if (space == NULL) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "logical space %s for %s/%s is not registered",
                      binding->space_source, ref.repo, obj->object);
            }
            pin = find_pin(snap, binding->space_source);
            if (pin != NULL && pin->sha[0] != '\0' &&
                !str_eq(pin->sha, space->sha)) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "snapshot %s pins %s to %s but the logical space digest "
                      "is %s",
                      snap->id, binding->space_source, pin->sha, space->sha);
            }
            snprintf(result->logical_space, sizeof(result->logical_space), "%s",
                     binding->space_source);
        } else {
            snprintf(result->logical_space, sizeof(result->logical_space),
                     "self:%s/%s", obj->object, role);
        }
        result->has_logical_space = 1;
        has_span = binding->has_span;
        span_start = binding->span_start;
        span_end = binding->span_end;
        if (has_span) {
            result->has_logical_span = 1;
            result->span_start = span_start;
            result->span_end = span_end;
        }
        if (str_eq(role, "text-file") && shared_space) {
            if (!str_eq(binding->content_sha, space->sha) ||
                binding->content_bytes != space->bytes) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "text-file facet %s does not equal its logical space",
                      role);
            }
            if (blob_read_raw(reg, space->sha, &content, &content_len, detail,
                              sizeof(detail)) != 0) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT, "%s", detail);
            }
            if ((unsigned long long)content_len !=
                (unsigned long long)space->bytes) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "logical space %s has the wrong length", space->sha);
            }
            copy_str(content_sha, sizeof(content_sha), space->sha);
        } else {
            if (blob_read_raw(reg, binding->content_sha, &content,
                              &content_len, detail, sizeof(detail)) != 0) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT, "%s", detail);
            }
            if ((unsigned long long)content_len !=
                (unsigned long long)binding->content_bytes) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "facet %s content length disagrees with the registry",
                      role);
            }
            copy_str(content_sha, sizeof(content_sha), binding->content_sha);
        }
        copy_str(result->content_sha256, sizeof(result->content_sha256),
                 content_sha);
    } else {
        const char *prec = binding->precision[0] ? binding->precision : "block";
        if (blob_read_raw(reg, binding->content_sha, &content, &content_len,
                          detail, sizeof(detail)) != 0) {
            RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT, "%s", detail);
        }
        if ((unsigned long long)content_len !=
            (unsigned long long)binding->content_bytes) {
            RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                  "image facet %s content length disagrees with the registry",
                  role);
        }
        copy_str(content_sha, sizeof(content_sha), binding->content_sha);
        copy_str(result->content_sha256, sizeof(result->content_sha256),
                 content_sha);
        copy_str(result->precision, sizeof(result->precision), prec);
        result->image_width = binding->width;
        result->image_height = binding->height;
        set_result_mapping(result, binding->page, binding->doc, binding->region,
                           binding->has_line_offset, binding->line_offset);
    }

    /* ---- selector ---- */
    if (!ref.has_selector) {
        if (is_text) {
            if (!utf8_valid(content, content_len)) {
                RFAIL(HOLO_OBJREF_ERR_INVALID_UTF8,
                      "facet %s content is not valid UTF-8", role);
            }
            set_result_mapping(result, binding->page, binding->doc,
                               binding->region, binding->has_line_offset,
                               binding->line_offset);
        }
        selected = content;
        selected_len = content_len;
        content = NULL;
        copy_str(selected_sha, sizeof(selected_sha), content_sha);
    } else if (ref.selector_kind == 1) {
        /* utf8-bytes over the logical byte space */
        size_t space_len2;
        if (!is_text || !result->has_logical_space) {
            RFAIL(HOLO_OBJREF_ERR_SELECTOR_NOT_ALLOWED_FOR_FACET,
                  "utf8-bytes is not allowed on facet %s", role);
        }
        if (shared_space) {
            if (blob_read_raw(reg, space->sha, &space_data, &space_len, detail,
                              sizeof(detail)) != 0) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT, "%s", detail);
            }
            if ((unsigned long long)space_len !=
                (unsigned long long)space->bytes) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "logical space %s has the wrong length", space->sha);
            }
            space_owned = 1;
        } else {
            space_data = content;
            space_len = content_len;
            space_owned = 0;
        }
        space_len2 = space_len;
        if ((unsigned long long)ref.end > (unsigned long long)space_len2) {
            RFAIL(HOLO_OBJREF_ERR_BYTE_RANGE_OUT_OF_BOUNDS,
                  "byte range [%lld,%lld) exceeds logical space length %zu",
                  ref.start, ref.end, space_len2);
        }
        if (ref.start < span_start || ref.end > span_end) {
            RFAIL(HOLO_OBJREF_ERR_BYTE_RANGE_OUTSIDE_OBJECT,
                  "byte range [%lld,%lld) is outside object span [%lld,%lld)",
                  ref.start, ref.end, span_start, span_end);
        }
        if (!utf8_is_boundary(space_data, space_len2, (size_t)ref.start) ||
            !utf8_is_boundary(space_data, space_len2, (size_t)ref.end)) {
            RFAIL(HOLO_OBJREF_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY,
                  "byte range [%lld,%lld) is not on UTF-8 code-point boundaries",
                  ref.start, ref.end);
        }
        selected_len = (size_t)(ref.end - ref.start);
        selected = (unsigned char *)malloc(selected_len + 1);
        if (selected == NULL) {
            RFAIL(HOLO_OBJREF_ERR_OUT_OF_MEMORY, "out of memory");
        }
        memcpy(selected, space_data + ref.start, selected_len);
        selected[selected_len] = '\0';
        if (!utf8_valid(selected, selected_len)) {
            RFAIL(HOLO_OBJREF_ERR_INVALID_UTF8,
                  "selected bytes are not valid UTF-8");
        }
        sha_hex(selected, selected_len, selected_sha);
        result->has_selector_range = 1;
        result->selected_start = ref.start;
        result->selected_end = ref.end;
        if (binding_mapping(binding)) {
            set_result_mapping(result, binding->page, binding->doc,
                               binding->region, binding->has_line_offset,
                               binding->line_offset);
        } else if (shared_space) {
            /* A01/K1 §5.2 row ownership for a text-file range: the row that
             * contains `start` is unique; page/doc/region/line_offset come
             * from that row.  A selection may extend past the row into the
             * next one (A01 maps such a range by its start row and reports
             * match_offset = null); A02 does not expose match offsets.  If no
             * registered mapped row contains `start`, the region table and
             * the text disagree -> rejected SNAPSHOT_CORRUPT (never OK with
             * has_mapping == 0). */
            size_t k;
            int mapped = 0;
            for (k = 0; k < reg->binding_count; k++) {
                const ObjBinding *cand = &reg->bindings[k];
                if (str_eq(cand->repo, ref.repo) &&
                    str_eq(cand->generation, resolved_gen) &&
                    str_eq(cand->space_source, binding->space_source) &&
                    cand->has_span && binding_mapping(cand) &&
                    cand->span_start <= ref.start &&
                    ref.start < cand->span_end) {
                    set_result_mapping(result, cand->page, cand->doc,
                                       cand->region, cand->has_line_offset,
                                       cand->line_offset);
                    mapped = 1;
                    break;
                }
            }
            if (!mapped) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "byte offset %lld is not inside any registered mapped "
                      "text row on space %s",
                      ref.start, binding->space_source);
            }
        }
    } else {
        /* rect-px on a page-image facet */
        long long W, H;
        long long avail_rank, req_rank;
        size_t row;
        if (!str_eq(role, "page-image")) {
            RFAIL(HOLO_OBJREF_ERR_SELECTOR_NOT_ALLOWED_FOR_FACET,
                  "rect-px is only allowed on page-image facets, not %s", role);
        }
        W = binding->width;
        H = binding->height;
        if (W <= 0 || H <= 0) {
            RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                  "page-image facet %s has no page geometry", role);
        }
        if (ref.x > W || ref.w > W - ref.x || ref.y > H || ref.h > H - ref.y) {
            RFAIL(HOLO_OBJREF_ERR_RECT_OUT_OF_BOUNDS,
                  "rect [%lld,%lld,%lld,%lld] is outside page image %lldx%lld",
                  ref.x, ref.y, ref.w, ref.h, W, H);
        }
        avail_rank = precision_rank(binding->precision[0]
                                        ? binding->precision
                                        : "block");
        req_rank = precision_rank(ref.precision);
        if (avail_rank < 0 || req_rank < 0) {
            RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                  "invalid precision in registry or selector");
        }
        if (req_rank > avail_rank) {
            RFAIL(HOLO_OBJREF_ERR_PRECISION_NOT_AVAILABLE,
                  "requested precision %s is finer than available %s",
                  ref.precision, binding->precision[0] ? binding->precision
                                                       : "block");
        }
        {
            size_t maxsz = (size_t)-1;
            size_t expected;
            if ((unsigned long long)W > (unsigned long long)maxsz / 3u ||
                (unsigned long long)H > (unsigned long long)maxsz / 3u ||
                (unsigned long long)ref.w > (unsigned long long)maxsz ||
                (unsigned long long)ref.h > (unsigned long long)maxsz) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "image geometry overflows size_t");
            }
            expected = (size_t)W * (size_t)H * 3u;
            if (content_len != expected) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "page-image %s is not W*H*3 RGB888 bytes", role);
            }
            if ((unsigned long long)ref.w >
                (unsigned long long)maxsz / 3u / (unsigned long long)ref.h) {
                RFAIL(HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT,
                      "crop geometry overflows size_t");
            }
            selected_len = (size_t)ref.w * (size_t)ref.h * 3u;
            selected = (unsigned char *)malloc(selected_len + 1);
            if (selected == NULL) {
                RFAIL(HOLO_OBJREF_ERR_OUT_OF_MEMORY, "out of memory");
            }
            for (row = 0; row < (size_t)ref.h; row++) {
                size_t src = ((size_t)(ref.y + (long long)row) * (size_t)W +
                              (size_t)ref.x) *
                             3u;
                memcpy(selected + row * (size_t)ref.w * 3u, content + src,
                       (size_t)ref.w * 3u);
            }
            selected[selected_len] = '\0';
        }
        sha_hex(selected, selected_len, selected_sha);
        result->has_rect = 1;
        result->rect_x = ref.x;
        result->rect_y = ref.y;
        result->rect_w = ref.w;
        result->rect_h = ref.h;
        copy_str(result->precision, sizeof(result->precision), ref.precision);
        result->image_width = W;
        result->image_height = H;
    }

    /* ---- digest pin (last, K1 §3.2 step 8) ---- */
    if (ref.has_check && !str_eq(ref.check, selected_sha)) {
        RFAIL(HOLO_OBJREF_ERR_DIGEST_MISMATCH,
              "check.content_sha256 %s != selected bytes digest %s", ref.check,
              selected_sha);
    }

    copy_str(result->selected_sha256, sizeof(result->selected_sha256),
             selected_sha);
    result->selected = selected;
    result->selected_len = selected_len;
    selected = NULL;
    result->outcome = HOLO_OBJREF_OUTCOME_OK;
    result->error = HOLO_OBJREF_OK;
    copy_str(result->error_name, sizeof(result->error_name), "OK");
    result->error_detail[0] = '\0';
    if (obj->promoted) {
        result->promoted = 1;
        copy_str(result->promoted_repo, sizeof(result->promoted_repo),
                 obj->pf_repo);
        copy_str(result->promoted_object, sizeof(result->promoted_object),
                 obj->pf_object);
        copy_str(result->promoted_facet, sizeof(result->promoted_facet),
                 obj->pf_facet);
        copy_str(result->promoted_snapshot, sizeof(result->promoted_snapshot),
                 obj->pf_snapshot);
    }
    free(content);
    if (space_owned) {
        free(space_data);
    }
    free(selected);
    return HOLO_OBJREF_OK;
#undef RFAIL
}

void holo_objref_result_clear(HoloObjRefResult *result) {
    if (result == NULL) {
        return;
    }
    free(result->selected);
    memset(result, 0, sizeof(*result));
}

/* ------------------------------------------------------------------------- */
/* Index entries and logical-hit dedup (K1 §4.4)                             */
/* ------------------------------------------------------------------------- */
static int same_logical_key(const ObjIndexEntry *a, const ObjIndexEntry *b) {
    return str_eq(a->repo, b->repo) && str_eq(a->snapshot, b->snapshot) &&
           str_eq(a->unit, b->unit) && str_eq(a->space_key, b->space_key) &&
           a->start == b->start && a->end == b->end &&
           str_eq(a->needle, b->needle);
}

static ObjIndexEntry *find_index_entry(HoloObjRefRegistry *reg,
                                       const char *entry_id) {
    size_t i;
    for (i = 0; i < reg->index_count; i++) {
        if (str_eq(reg->index[i].entry_id, entry_id)) {
            return &reg->index[i];
        }
    }
    return NULL;
}

static const ObjIndexEntry *find_index_entry_c(const HoloObjRefRegistry *reg,
                                               const char *entry_id) {
    size_t i;
    for (i = 0; i < reg->index_count; i++) {
        if (str_eq(reg->index[i].entry_id, entry_id)) {
            return &reg->index[i];
        }
    }
    return NULL;
}

HoloObjRefError holo_objref_index_add(HoloObjRefRegistry *reg,
                                      const HoloObjRefIndexSpec *spec,
                                      char *error, size_t error_len) {
    HoloObjRefResult res;
    HoloObjRefError err;
    char ebuf[256] = {0};
    ObjIndexEntry *existing;
    ObjIndexEntry *e;
    PendingSet pending;
    long long start = 0, end = 0;

    if (reg == NULL || spec == NULL || spec->entry_id == NULL ||
        spec->route == NULL || spec->ref_json == NULL || spec->needle == NULL) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "index entry needs entry_id, route, ref_json, needle");
    }
    if (!is_token_cstr(spec->entry_id, 64)) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "entry_id '%s' is not a valid token", spec->entry_id);
    }
    if (!str_eq(spec->route, "facet") && !str_eq(spec->route, "node")) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "route must be facet or node");
    }
    if (spec->needle[0] == '\0' || strlen(spec->needle) >= R_NEEDLE ||
        !utf8_valid((const unsigned char *)spec->needle, strlen(spec->needle))) {
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "needle must be non-empty UTF-8 of at most %d bytes",
                        R_NEEDLE - 1);
    }
    memset(&res, 0, sizeof(res));
    err = holo_objref_resolve(reg, spec->ref_json, &res, ebuf, sizeof(ebuf));
    if (err != HOLO_OBJREF_OK) {
        char detail[256];
        copy_str(detail, sizeof(detail), res.error_detail);
        holo_objref_result_clear(&res);
        return fail_msg(error, error_len, err,
                        "index entry references an unresolvable target: %s",
                        detail);
    }
    if (!res.has_logical_space || res.has_rect) {
        holo_objref_result_clear(&res);
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "index entries require a text facet with a logical byte "
                        "space");
    }
    if (str_eq(spec->route, "node") && !res.promoted) {
        holo_objref_result_clear(&res);
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "route node requires a promoted node target");
    }
    if (res.has_selector_range) {
        start = res.selected_start;
        end = res.selected_end;
    } else if (res.has_logical_span) {
        start = res.span_start;
        end = res.span_end;
    } else {
        holo_objref_result_clear(&res);
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "index entry has no logical range");
    }
    /* K1 §4.4: an index entry is a search hit.  The stored needle must occur
     * in the bytes this entry selects (the selector range when present, else
     * the whole facet content); a mis-keyed entry is rejected at add time so
     * queries can never report a non-hit as a logical hit. */
    if (!bytes_contains(res.selected, res.selected_len,
                        (const unsigned char *)spec->needle,
                        strlen(spec->needle))) {
        holo_objref_result_clear(&res);
        return fail_msg(error, error_len, HOLO_OBJREF_ERR_INVALID_ARGUMENT,
                        "needle '%s' does not occur in the selected bytes; an "
                        "index entry must describe a real hit",
                        spec->needle);
    }
    existing = find_index_entry(reg, spec->entry_id);
    if (existing != NULL) {
        int same = str_eq(existing->route, spec->route) &&
                   str_eq(existing->repo, res.repo) &&
                   str_eq(existing->object, res.object) &&
                   str_eq(existing->facet, res.facet) &&
                   str_eq(existing->needle, spec->needle) &&
                   str_eq(existing->snapshot, res.resolved_snapshot) &&
                   str_eq(existing->unit, res.unit) &&
                   str_eq(existing->space_key, res.logical_space) &&
                   existing->start == start && existing->end == end;
        holo_objref_result_clear(&res);
        if (!same) {
            return fail_msg(error, error_len,
                            HOLO_OBJREF_ERR_REGISTRATION_CONFLICT,
                            "index entry id %s is already used for a different "
                            "logical hit",
                            spec->entry_id);
        }
        return HOLO_OBJREF_OK;
    }
    memset(&pending, 0, sizeof(pending));
    err = pregrow_arrays(reg, &pending, 0, 0, 0, 0, 0, 1);
    if (err != HOLO_OBJREF_OK) {
        holo_objref_result_clear(&res);
        return fail_msg(error, error_len, err, "out of memory");
    }
    e = &reg->index[reg->index_count];
    memset(e, 0, sizeof(*e));
    copy_str(e->entry_id, sizeof(e->entry_id), spec->entry_id);
    copy_str(e->route, sizeof(e->route), spec->route);
    copy_str(e->repo, sizeof(e->repo), res.repo);
    copy_str(e->object, sizeof(e->object), res.object);
    copy_str(e->facet, sizeof(e->facet), res.facet);
    copy_str(e->needle, sizeof(e->needle), spec->needle);
    copy_str(e->snapshot, sizeof(e->snapshot), res.resolved_snapshot);
    copy_str(e->unit, sizeof(e->unit), res.unit);
    copy_str(e->space_key, sizeof(e->space_key), res.logical_space);
    e->start = start;
    e->end = end;
    reg->index_count++;
    holo_objref_result_clear(&res);
    return registry_commit(reg, &pending, error, error_len);
}

typedef struct {
    const ObjIndexEntry *rep; /* first entry in registration order */
    size_t canonical;         /* index into reg->index */
    size_t facet_canonical;   /* index or 0 when none */
    int has_facet_canonical;
    size_t member_count;
} HitGroup;

static int hit_group_compare(const void *pa, const void *pb) {
    const HitGroup *a = *(const HitGroup *const *)pa;
    const HitGroup *b = *(const HitGroup *const *)pb;
    const ObjIndexEntry *ea = a->rep;
    const ObjIndexEntry *eb = b->rep;
    int c;
    if ((c = strcmp(ea->repo, eb->repo)) != 0) {
        return c;
    }
    if ((c = strcmp(ea->snapshot, eb->snapshot)) != 0) {
        return c;
    }
    if ((c = strcmp(ea->unit, eb->unit)) != 0) {
        return c;
    }
    if ((c = strcmp(ea->space_key, eb->space_key)) != 0) {
        return c;
    }
    if (ea->start != eb->start) {
        return ea->start < eb->start ? -1 : 1;
    }
    if (ea->end != eb->end) {
        return ea->end < eb->end ? -1 : 1;
    }
    if ((c = strcmp(ea->needle, eb->needle)) != 0) {
        return c;
    }
    if (a->canonical != b->canonical) {
        return a->canonical < b->canonical ? -1 : 1;
    }
    return 0;
}

static int build_hit_groups(const HoloObjRefRegistry *reg, const char *needle,
                            HitGroup **out_groups, size_t *out_count) {
    HitGroup *groups = NULL;
    size_t count = 0, cap = 0;
    size_t i, j;
    *out_groups = NULL;
    *out_count = 0;
    if (reg->index_count == 0) {
        return 0;
    }
    for (i = 0; i < reg->index_count; i++) {
        const ObjIndexEntry *e = &reg->index[i];
        int found = -1;
        if (needle != NULL && !str_eq(e->needle, needle)) {
            continue;
        }
        for (j = 0; j < count; j++) {
            if (same_logical_key(groups[j].rep, e)) {
                found = (int)j;
                break;
            }
        }
        if (found < 0) {
            HitGroup *g;
            if (array_room((void **)&groups, &cap, count, sizeof(HitGroup)) !=
                0) {
                free(groups);
                return -1;
            }
            g = &groups[count];
            memset(g, 0, sizeof(*g));
            g->rep = e;
            g->canonical = i;
            g->member_count = 1;
            if (str_eq(e->route, "facet")) {
                g->has_facet_canonical = 1;
                g->facet_canonical = i;
            }
            count++;
        } else {
            HitGroup *g = &groups[found];
            g->member_count++;
            if (str_eq(e->route, "facet") && !g->has_facet_canonical) {
                g->has_facet_canonical = 1;
                g->facet_canonical = i;
            }
        }
    }
    for (j = 0; j < count; j++) {
        if (groups[j].has_facet_canonical) {
            groups[j].canonical = groups[j].facet_canonical;
        }
    }
    *out_groups = groups;
    *out_count = count;
    return 0;
}

HoloObjRefError holo_objref_index_query(const HoloObjRefRegistry *reg,
                                        const char *needle, HoloObjRefHit *out,
                                        size_t cap, size_t *total) {
    HitGroup *groups = NULL;
    size_t count = 0;
    size_t i;
    HitGroup **sorted = NULL;

    if (reg == NULL || total == NULL) {
        return HOLO_OBJREF_ERR_INVALID_ARGUMENT;
    }
    if (build_hit_groups(reg, needle, &groups, &count) != 0) {
        return HOLO_OBJREF_ERR_OUT_OF_MEMORY;
    }
    *total = count;
    if (count == 0 || out == NULL || cap == 0) {
        free(groups);
        return HOLO_OBJREF_OK;
    }
    sorted = (HitGroup **)malloc(count * sizeof(HitGroup *));
    if (sorted == NULL) {
        free(groups);
        return HOLO_OBJREF_ERR_OUT_OF_MEMORY;
    }
    for (i = 0; i < count; i++) {
        sorted[i] = &groups[i];
    }
    qsort(sorted, count, sizeof(HitGroup *), hit_group_compare);
    for (i = 0; i < cap && i < count; i++) {
        const ObjIndexEntry *e = &reg->index[sorted[i]->canonical];
        HoloObjRefHit *h = &out[i];
        memset(h, 0, sizeof(*h));
        copy_str(h->entry_id, sizeof(h->entry_id), e->entry_id);
        copy_str(h->route, sizeof(h->route), e->route);
        copy_str(h->repo, sizeof(h->repo), e->repo);
        copy_str(h->object, sizeof(h->object), e->object);
        copy_str(h->facet, sizeof(h->facet), e->facet);
        copy_str(h->needle, sizeof(h->needle), e->needle);
        copy_str(h->resolved_snapshot, sizeof(h->resolved_snapshot),
                 e->snapshot);
        copy_str(h->unit, sizeof(h->unit), e->unit);
        copy_str(h->space_key, sizeof(h->space_key), e->space_key);
        h->start = e->start;
        h->end = e->end;
        h->alias_count = sorted[i]->member_count - 1;
    }
    free(sorted);
    free(groups);
    return HOLO_OBJREF_OK;
}

HoloObjRefError holo_objref_index_aliases(const HoloObjRefRegistry *reg,
                                          const char *canonical_entry_id,
                                          HoloObjRefAlias *out, size_t cap,
                                          size_t *total) {
    const ObjIndexEntry *canonical;
    const ObjIndexEntry *first = NULL;
    const ObjIndexEntry *first_facet = NULL;
    size_t i;
    size_t seen = 0;

    if (reg == NULL || canonical_entry_id == NULL || total == NULL) {
        return HOLO_OBJREF_ERR_INVALID_ARGUMENT;
    }
    *total = 0;
    canonical = find_index_entry_c(reg, canonical_entry_id);
    if (canonical == NULL) {
        return HOLO_OBJREF_ERR_NOT_FOUND;
    }
    for (i = 0; i < reg->index_count; i++) {
        const ObjIndexEntry *e = &reg->index[i];
        if (!same_logical_key(e, canonical)) {
            continue;
        }
        if (first == NULL) {
            first = e;
        }
        if (first_facet == NULL && str_eq(e->route, "facet")) {
            first_facet = e;
        }
    }
    if ((first_facet != NULL ? first_facet : first) != canonical) {
        return HOLO_OBJREF_ERR_NOT_FOUND;
    }
    for (i = 0; i < reg->index_count; i++) {
        const ObjIndexEntry *e = &reg->index[i];
        if (e == canonical || !same_logical_key(e, canonical)) {
            continue;
        }
        if (out != NULL && seen < cap) {
            HoloObjRefAlias *a = &out[seen];
            memset(a, 0, sizeof(*a));
            copy_str(a->entry_id, sizeof(a->entry_id), e->entry_id);
            copy_str(a->route, sizeof(a->route), e->route);
            copy_str(a->repo, sizeof(a->repo), e->repo);
            copy_str(a->object, sizeof(a->object), e->object);
            copy_str(a->facet, sizeof(a->facet), e->facet);
            copy_str(a->outcome, sizeof(a->outcome), "ok");
            a->resolvable = 1;
        }
        seen++;
    }
    *total = seen;
    return HOLO_OBJREF_OK;
}

/* ------------------------------------------------------------------------- */
/* Introspection and annotation accessors                                    */
/* ------------------------------------------------------------------------- */
HoloObjRefError holo_objref_stats(const HoloObjRefRegistry *reg,
                                  HoloObjRefStats *out) {
    size_t i, total_annotations = 0;
    if (reg == NULL || out == NULL) {
        return HOLO_OBJREF_ERR_INVALID_ARGUMENT;
    }
    for (i = 0; i < reg->object_count; i++) {
        total_annotations += reg->objects[i].annotation_count;
    }
    memset(out, 0, sizeof(*out));
    out->repos = reg->repo_count;
    out->snapshots = reg->snapshot_count;
    out->spaces = reg->space_count;
    out->objects = reg->object_count;
    out->bindings = reg->binding_count;
    out->blobs = reg->blob_count;
    out->provenance = reg->provenance_count;
    out->index_entries = reg->index_count;
    out->annotations = total_annotations;
    return HOLO_OBJREF_OK;
}

size_t holo_objref_blob_count(const HoloObjRefRegistry *reg) {
    return reg != NULL ? reg->blob_count : 0;
}

HoloObjRefError holo_objref_blob_info(const HoloObjRefRegistry *reg,
                                      const char *sha256,
                                      HoloObjRefBlobInfo *out) {
    int idx;
    size_t i;
    size_t objects = 0;
    if (reg == NULL || sha256 == NULL || out == NULL) {
        return HOLO_OBJREF_ERR_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    idx = blob_index(reg, sha256);
    if (idx < 0) {
        return HOLO_OBJREF_ERR_NOT_FOUND;
    }
    out->stored_copies = 1;
    out->bytes = reg->blobs[idx].bytes;
    copy_str(out->sha256, sizeof(out->sha256), sha256);
    for (i = 0; i < reg->binding_count; i++) {
        const ObjBinding *b = &reg->bindings[i];
        if (b->has_content && str_eq(b->content_sha, sha256)) {
            size_t k;
            int seen = 0;
            out->binding_count++;
            for (k = 0; k < i; k++) {
                const ObjBinding *prev = &reg->bindings[k];
                if (prev->has_content && str_eq(prev->content_sha, sha256) &&
                    str_eq(prev->repo, b->repo) &&
                    str_eq(prev->object, b->object)) {
                    seen = 1;
                    break;
                }
            }
            if (!seen) {
                objects++;
            }
        }
    }
    for (i = 0; i < reg->space_count; i++) {
        if (str_eq(reg->spaces[i].sha, sha256)) {
            out->space_count++;
        }
    }
    out->object_count = (int)objects;
    return HOLO_OBJREF_OK;
}

HoloObjRefError holo_objref_promoted_from(const HoloObjRefRegistry *reg,
                                          const char *repo, const char *object,
                                          HoloObjRefPromotedFrom *out) {
    const ObjRepo *r;
    const ObjObject *o;
    if (reg == NULL || repo == NULL || object == NULL || out == NULL) {
        return HOLO_OBJREF_ERR_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    r = find_repo_c(reg, repo);
    if (r == NULL) {
        return HOLO_OBJREF_ERR_REPO_UNKNOWN;
    }
    o = find_object_c(reg, repo, object);
    if (o == NULL) {
        return HOLO_OBJREF_ERR_OBJECT_NOT_FOUND;
    }
    if (!o->promoted) {
        return HOLO_OBJREF_OK;
    }
    out->present = 1;
    copy_str(out->repo, sizeof(out->repo), o->pf_repo);
    copy_str(out->object, sizeof(out->object), o->pf_object);
    copy_str(out->facet, sizeof(out->facet), o->pf_facet);
    copy_str(out->snapshot, sizeof(out->snapshot), o->pf_snapshot);
    return HOLO_OBJREF_OK;
}

size_t holo_objref_provenance_count(const HoloObjRefRegistry *reg) {
    return reg != NULL ? reg->provenance_count : 0;
}

HoloObjRefError holo_objref_provenance_get(const HoloObjRefRegistry *reg,
                                           size_t index,
                                           HoloObjRefProvenanceEdge *out) {
    const ObjProv *p;
    if (reg == NULL || out == NULL) {
        return HOLO_OBJREF_ERR_INVALID_ARGUMENT;
    }
    if (index >= reg->provenance_count) {
        return HOLO_OBJREF_ERR_NOT_FOUND;
    }
    memset(out, 0, sizeof(*out));
    p = &reg->provenance[index];
    copy_str(out->kind, sizeof(out->kind), p->kind);
    copy_str(out->from_repo, sizeof(out->from_repo), p->from_repo);
    copy_str(out->from_object, sizeof(out->from_object), p->from_object);
    copy_str(out->from_facet, sizeof(out->from_facet), p->from_facet);
    copy_str(out->to_repo, sizeof(out->to_repo), p->to_repo);
    copy_str(out->to_object, sizeof(out->to_object), p->to_object);
    copy_str(out->to_facet, sizeof(out->to_facet), p->to_facet);
    copy_str(out->snapshot, sizeof(out->snapshot), p->snapshot);
    copy_str(out->to_content_sha256, sizeof(out->to_content_sha256), p->to_sha);
    copy_str(out->operation_ref, sizeof(out->operation_ref), p->operation_ref);
    copy_str(out->recorded_at, sizeof(out->recorded_at), p->recorded_at);
    copy_str(out->recorded_by, sizeof(out->recorded_by), p->recorded_by);
    return HOLO_OBJREF_OK;
}

size_t holo_objref_annotation_count(const HoloObjRefRegistry *reg,
                                    const char *repo, const char *object) {
    const ObjObject *o;
    if (reg == NULL || repo == NULL || object == NULL) {
        return 0;
    }
    o = find_object_c(reg, repo, object);
    return o != NULL ? o->annotation_count : 0;
}

const char *holo_objref_annotation_key(const HoloObjRefRegistry *reg,
                                       const char *repo, const char *object,
                                       size_t index) {
    const ObjObject *o;
    if (reg == NULL || repo == NULL || object == NULL) {
        return NULL;
    }
    o = find_object_c(reg, repo, object);
    if (o == NULL || index >= o->annotation_count) {
        return NULL;
    }
    return o->annotations[index].key;
}

const char *holo_objref_annotation_value(const HoloObjRefRegistry *reg,
                                         const char *repo, const char *object,
                                         size_t index) {
    const ObjObject *o;
    if (reg == NULL || repo == NULL || object == NULL) {
        return NULL;
    }
    o = find_object_c(reg, repo, object);
    if (o == NULL || index >= o->annotation_count) {
        return NULL;
    }
    return o->annotations[index].value;
}
