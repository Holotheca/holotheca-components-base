/* SPDX-License-Identifier: Apache-2.0 */
/*
 * holo-region-map: region table validation and text-hit -> region / page-image
 * mapping (M4.2 / A03).  See include/holo/region_map.h and
 * holotheca-spec docs/region-table-v1.md.
 *
 * Reuses the existing primitives: holo-sha256 (digests), holo-json (table
 * parsing), holo-io (UTF-8 paths, atomic replacement helpers), holo-object-refs
 * (A02 registry registration and image/crop resolution).  The PNG decoder and
 * the DEFLATE/zlib inflater below are self-contained because the component
 * base does not link zlib.
 */
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "holo/io.h"
#include "holo/json.h"
#include "holo/object_refs.h"
#include "holo/region_map.h"
#include "holo/sha256.h"

#ifdef _WIN32
#include <windows.h>
#endif

#define R_MAX_PATH 1024
#define R_MAX_REF 400
#define R_MAX_REGION_BYTES (256u * 1024u * 1024u)
#define R_MAX_PAGE_IMAGE_BYTES (512u * 1024u * 1024u)
/* Largest accepted region rect component (2^31-1); mirrored by the schema
 * (regions[].rect maximum) and by tests/check_region_table.py.  A rectangle
 * whose x/y/w/h exceeds this, or whose x+w / y+h does not fit its declared
 * page image, is RECT_OUT_OF_BOUNDS; all arithmetic is overflow-safe. */
#define R_RECT_MAX 2147483647LL

static void set_err(char *error, size_t error_len, const char *fmt, ...) {
    if (error == NULL || error_len == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(error, error_len, fmt, ap);
    va_end(ap);
    error[error_len - 1] = '\0';
}

/* ------------------------------------------------------------------------- */
/* Error names and outcomes                                                   */
/* ------------------------------------------------------------------------- */

const char *holo_region_error_name(HoloRegionError error) {
    switch (error) {
    case HOLO_REGION_OK:
        return "OK";
    case HOLO_REGION_ERR_TABLE_FORMAT_UNKNOWN:
        return "TABLE_FORMAT_UNKNOWN";
    case HOLO_REGION_ERR_TABLE_CORRUPT:
        return "TABLE_CORRUPT";
    case HOLO_REGION_ERR_IO:
        return "IO_ERROR";
    case HOLO_REGION_ERR_INVALID_ARGUMENT:
        return "INVALID_ARGUMENT";
    case HOLO_REGION_ERR_OUT_OF_MEMORY:
        return "OUT_OF_MEMORY";
    case HOLO_REGION_ERR_HIT_MISMATCH:
        return "HIT_MISMATCH";
    case HOLO_REGION_ERR_UNKNOWN_REGION:
        return "UNKNOWN_REGION";
    case HOLO_REGION_ERR_REGION_MISMATCH:
        return "REGION_MISMATCH";
    case HOLO_REGION_ERR_PAGE_UNKNOWN:
        return "PAGE_UNKNOWN";
    case HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED:
        return "PAGE_IMAGE_NOT_RETAINED";
    case HOLO_REGION_ERR_REGION_IMAGE_MISSING:
        return "REGION_IMAGE_MISSING";
    case HOLO_REGION_ERR_REGION_IMAGE_MISMATCH:
        return "REGION_IMAGE_MISMATCH";
    case HOLO_REGION_ERR_IMAGE_DECODE:
        return "IMAGE_DECODE_FAILED";
    case HOLO_REGION_ERR_UNSUPPORTED_PHASE:
        return "UNSUPPORTED_PHASE";
    case HOLO_REGION_ERR_REGISTRY_FORMAT_UNKNOWN:
        return "REGISTRY_FORMAT_UNKNOWN";
    case HOLO_REGION_ERR_REGISTRY_CORRUPT:
        return "REGISTRY_CORRUPT";
    case HOLO_REGION_ERR_REGISTRY_IO:
        return "REGISTRY_IO";
    case HOLO_REGION_ERR_REGISTRATION_CONFLICT:
        return "REGISTRATION_CONFLICT";
    case HOLO_REGION_ERR_REGISTRY_NOT_FOUND:
        return "REGISTRY_NOT_FOUND";
    case HOLO_REGION_ERR_REGISTRY_UNSUPPORTED:
        return "REGISTRY_UNSUPPORTED";
    default:
        break;
    }
    if ((int)error >= 1 && (int)error <= 64) {
        return holo_objref_error_name((HoloObjRefError)error);
    }
    return "UNKNOWN_ERROR";
}

HoloObjRefOutcome holo_region_error_outcome(HoloRegionError error) {
    if (error == HOLO_REGION_OK) {
        return HOLO_OBJREF_OUTCOME_OK;
    }
    if ((int)error >= 1 && (int)error <= 64) {
        return holo_objref_error_outcome((HoloObjRefError)error);
    }
    switch (error) {
    case HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED:
    case HOLO_REGION_ERR_REGION_IMAGE_MISSING:
        return HOLO_OBJREF_OUTCOME_UNAVAILABLE;
    default:
        return HOLO_OBJREF_OUTCOME_REJECTED;
    }
}

HoloRegionError holo_region_error_from_objref(HoloObjRefError error) {
    switch ((int)error) {
    case 0:
        return HOLO_REGION_OK;
    case 100:
        return HOLO_REGION_ERR_REGISTRY_FORMAT_UNKNOWN;
    case 101:
        return HOLO_REGION_ERR_REGISTRY_CORRUPT;
    case 102:
        return HOLO_REGION_ERR_IO;
    case 103:
        return HOLO_REGION_ERR_INVALID_ARGUMENT;
    case 104:
        return HOLO_REGION_ERR_REGISTRATION_CONFLICT;
    case 105:
        return HOLO_REGION_ERR_REGISTRY_NOT_FOUND;
    case 106:
        return HOLO_REGION_ERR_OUT_OF_MEMORY;
    case 107:
        return HOLO_REGION_ERR_REGISTRY_UNSUPPORTED;
    default:
        break;
    }
    if ((int)error >= 1 && (int)error <= 64) {
        return (HoloRegionError)(int)error;
    }
    return HOLO_REGION_ERR_TABLE_CORRUPT;
}

int holo_region_precision_rank(const char *precision) {
    if (precision == NULL) {
        return -1;
    }
    if (strcmp(precision, HOLO_REGION_PRECISION_BLOCK) == 0) {
        return 0;
    }
    if (strcmp(precision, HOLO_REGION_PRECISION_LINE) == 0) {
        return 1;
    }
    if (strcmp(precision, HOLO_REGION_PRECISION_WORD) == 0) {
        return 2;
    }
    if (strcmp(precision, HOLO_REGION_PRECISION_CHAR) == 0) {
        return 3;
    }
    return -1;
}

int holo_region_precision_allowed(const char *available, const char *requested) {
    int a = holo_region_precision_rank(available);
    int r = holo_region_precision_rank(requested);
    if (a < 0 || r < 0) {
        return -1;
    }
    /* A request may be equal to or coarser than the available precision. */
    return r <= a ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* Small generic helpers                                                      */
/* ------------------------------------------------------------------------- */

static const char *default_reason(HoloRegionError code) {
    switch (code) {
    case HOLO_REGION_ERR_PATH_NOT_IDENTITY:
        return "path_not_identity";
    case HOLO_REGION_ERR_URL_NOT_IDENTITY:
        return "url_not_identity";
    case HOLO_REGION_ERR_VOLUME_NOT_IDENTITY:
        return "volume_not_identity";
    case HOLO_REGION_ERR_PART_NOT_IDENTITY:
        return "part_not_identity";
    case HOLO_REGION_ERR_CURSOR_NOT_IDENTITY:
        return "cursor_not_identity";
    case HOLO_REGION_ERR_MUTABLE_CURRENT_FORBIDDEN:
        return "mutable_current_forbidden";
    case HOLO_REGION_ERR_SNAPSHOT_ID_INVALID:
        return "snapshot_id_invalid";
    case HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT:
        return "text_only_variant";
    case HOLO_REGION_ERR_IMAGE_MISSING_PAGE_IMAGE:
        return "missing_page_image";
    case HOLO_REGION_ERR_EXTERNAL_REPO_OFFLINE:
        return "external_repo_offline";
    case HOLO_REGION_ERR_REPO_NOT_MOUNTED:
        return "repo_not_mounted";
    case HOLO_REGION_ERR_VERSION_NOT_RETAINED:
        return "version_not_retained";
    case HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED:
        return "page_image_not_retained";
    case HOLO_REGION_ERR_REGION_IMAGE_MISSING:
        return "missing_region_image";
    case HOLO_REGION_ERR_REGION_IMAGE_MISMATCH:
        return "region_image_mismatch";
    case HOLO_REGION_ERR_PAGE_UNKNOWN:
        return "page_unknown";
    case HOLO_REGION_ERR_UNKNOWN_REGION:
        return "unknown_region";
    case HOLO_REGION_ERR_REGION_MISMATCH:
        return "region_mismatch";
    case HOLO_REGION_ERR_HIT_MISMATCH:
        return "offset_mismatch";
    case HOLO_REGION_ERR_DIGEST_MISMATCH:
        return "digest_mismatch";
    case HOLO_REGION_ERR_IMAGE_DECODE:
        return "image_decode_failed";
    case HOLO_REGION_ERR_IO:
        return "io_error";
    case HOLO_REGION_ERR_TABLE_CORRUPT:
        return "table_corrupt";
    case HOLO_REGION_ERR_TABLE_FORMAT_UNKNOWN:
        return "table_format_unknown";
    default:
        return "";
    }
}

static void copy_cstr(char *dst, size_t cap, const char *src) {
    if (dst == NULL || cap == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, cap, "%s", src);
}

/* Overflow-safe w*h*3 for a region rect / page image.  w and h must be
 * positive and at most R_RECT_MAX; returns 1 and sets *out when the product is
 * representable in long long, 0 otherwise. */
static int rect_pixel_bytes(long long w, long long h, long long *out) {
    if (w <= 0 || h <= 0 || w > R_RECT_MAX || h > R_RECT_MAX) {
        return 0;
    }
    if (w > (LLONG_MAX / 3) / h) {
        return 0;
    }
    *out = w * h * 3;
    return 1;
}

static int hex64_valid(const char *s) {
    size_t i;
    if (s == NULL || strlen(s) != 64) {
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

static int utf8_valid(const unsigned char *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        unsigned char c = s[i];
        int extra;
        unsigned int cp;
        int k;
        if (c < 0x80) {
            i++;
            continue;
        }
        if ((c & 0xE0) == 0xC0) {
            extra = 1;
            cp = c & 0x1Fu;
            if (cp < 2) {
                return 0;
            }
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            cp = c & 0x0Fu;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            cp = c & 0x07u;
            if (cp > 4) {
                return 0;
            }
        } else {
            return 0;
        }
        if (i + 1 + (size_t)extra > n) {
            return 0;
        }
        for (k = 1; k <= extra; k++) {
            unsigned char cc = s[i + (size_t)k];
            if ((cc & 0xC0) != 0x80) {
                return 0;
            }
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        if (extra == 1 && cp < 0x80) {
            return 0;
        }
        if (extra == 2 && cp < 0x800) {
            return 0;
        }
        if (extra == 3 && cp < 0x10000) {
            return 0;
        }
        if (cp >= 0xD800 && cp <= 0xDFFF) {
            return 0;
        }
        if (cp > 0x10FFFF) {
            return 0;
        }
        i += 1 + (size_t)extra;
    }
    return 1;
}

static int is_char_boundary(const unsigned char *s, size_t len, size_t off) {
    if (off == 0 || off == len) {
        return 1;
    }
    if (off > len) {
        return 0;
    }
    return (s[off] & 0xC0) != 0x80;
}

/* ^[A-Za-z0-9][A-Za-z0-9._-]*$ with at most maxlen bytes */
static int match_ident(const char *s, size_t maxlen) {
    size_t i;
    size_t n;
    if (s == NULL) {
        return 0;
    }
    n = strlen(s);
    if (n == 0 || n > maxlen) {
        return 0;
    }
    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') ||
          (s[0] >= '0' && s[0] <= '9'))) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

/* ^[a-z0-9][a-z0-9._-]*$ with at most maxlen bytes */
static int match_lower_ident(const char *s, size_t maxlen) {
    size_t i;
    size_t n;
    if (s == NULL) {
        return 0;
    }
    n = strlen(s);
    if (n == 0 || n > maxlen) {
        return 0;
    }
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9'))) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
              c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int match_generation(const char *s) {
    size_t i;
    size_t n;
    if (s == NULL) {
        return 0;
    }
    n = strlen(s);
    if (n < 8 || n > 127) {
        return 0;
    }
    if (strncmp(s, "gen-", 4) != 0) {
        return 0;
    }
    for (i = 4; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static int is_mutable_token(const char *s) {
    size_t i;
    char buf[16];
    if (s == NULL) {
        return 0;
    }
    if (strcmp(s, "*") == 0) {
        return 1;
    }
    if (strlen(s) >= sizeof(buf)) {
        return 0;
    }
    for (i = 0; s[i] != '\0'; i++) {
        char c = s[i];
        buf[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    buf[i] = '\0';
    return strcmp(buf, "current") == 0 || strcmp(buf, "fallback") == 0 ||
           strcmp(buf, "latest") == 0;
}

/* ------------------------------------------------------------------------- */
/* K1 section 2.2(4) identity guards (same classification/order as A01/A02)  */
/* ------------------------------------------------------------------------- */

static int ascii_lower(int c) {
    return (c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c;
}

static int ci_has_prefix(const char *s, const char *prefix) {
    size_t i;
    if (s == NULL || prefix == NULL) {
        return 0;
    }
    for (i = 0; prefix[i] != '\0'; i++) {
        if (s[i] == '\0' ||
            ascii_lower((unsigned char)s[i]) != ascii_lower((unsigned char)prefix[i])) {
            return 0;
        }
    }
    return 1;
}

/* `scheme://...` (A02 is_url_text). */
static int ident_url_text(const char *s) {
    size_t i;
    size_t n;
    if (s == NULL) {
        return 0;
    }
    n = strlen(s);
    if (n < 4 ||
        !((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z'))) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        char c = s[i];
        if (c == ':') {
            return i + 2 < n && s[i + 1] == '/' && s[i + 2] == '/';
        }
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-')) {
            return 0;
        }
    }
    return 0;
}

/* chunk / volume / part file names: contains ".chunk"/".part-" or ends with
 * ".holoset" (A02 is_volume_text; case-sensitive like A01/A02). */
static int ident_volume_text(const char *s) {
    size_t n;
    if (s == NULL) {
        return 0;
    }
    n = strlen(s);
    if (strstr(s, ".chunk") != NULL || strstr(s, ".part-") != NULL) {
        return 1;
    }
    return n >= 8 && strcmp(s + n - 8, ".holoset") == 0;
}

/* part-<digits> (A02 is_part_text). */
static int ident_part_text(const char *s) {
    size_t i;
    size_t n;
    if (s == NULL) {
        return 0;
    }
    n = strlen(s);
    if (n < 6 || strncmp(s, "part-", 5) != 0) {
        return 0;
    }
    for (i = 5; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
    }
    return 1;
}

/* `cursor`, `cursor-N...`, `cursor_N...`, `cursorN...` (A02 is_cursor_text). */
static int ident_cursor_text(const char *s) {
    size_t i = 6;
    size_t n;
    if (s == NULL) {
        return 0;
    }
    n = strlen(s);
    if (n < 6 || !ci_has_prefix(s, "cursor")) {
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
        if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
    }
    return 1;
}

/* A snapshot id starting with "cursor" (case-insensitive) is a call cursor,
 * not an identity (A02 is_cursor_prefix; broader than ident_cursor_text). */
static int ident_cursor_prefix(const char *s) {
    return s != NULL && ci_has_prefix(s, "cursor");
}

/* Path form: any slash/backslash/colon, leading "..", or (repo mode) any
 * leading dot (A02 has_path_text). */
static int ident_path_text(const char *s, int repo_mode) {
    size_t i;
    size_t n;
    if (s == NULL) {
        return 0;
    }
    n = strlen(s);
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

/* classify_repo: URL -> volume -> path -> pattern (REPO_ID_INVALID). */
static HoloRegionError classify_repo_id(const char *s) {
    if (ident_url_text(s)) {
        return HOLO_REGION_ERR_URL_NOT_IDENTITY;
    }
    if (ident_volume_text(s)) {
        return HOLO_REGION_ERR_VOLUME_NOT_IDENTITY;
    }
    if (ident_path_text(s, 1)) {
        return HOLO_REGION_ERR_PATH_NOT_IDENTITY;
    }
    if (!match_lower_ident(s, 64)) {
        return HOLO_REGION_ERR_REPO_ID_INVALID;
    }
    return HOLO_REGION_OK;
}

/* classify_object (A02 order): URL -> volume -> part -> cursor -> path ->
 * pattern (OBJECT_ID_INVALID). */
static HoloRegionError classify_object_id(const char *s) {
    if (ident_url_text(s)) {
        return HOLO_REGION_ERR_URL_NOT_IDENTITY;
    }
    if (ident_volume_text(s)) {
        return HOLO_REGION_ERR_VOLUME_NOT_IDENTITY;
    }
    if (ident_part_text(s)) {
        return HOLO_REGION_ERR_PART_NOT_IDENTITY;
    }
    if (ident_cursor_text(s)) {
        return HOLO_REGION_ERR_CURSOR_NOT_IDENTITY;
    }
    if (ident_path_text(s, 0)) {
        return HOLO_REGION_ERR_PATH_NOT_IDENTITY;
    }
    if (!match_ident(s, 128)) {
        return HOLO_REGION_ERR_OBJECT_ID_INVALID;
    }
    return HOLO_REGION_OK;
}

/* classify_snapshot (A02 order): mutable -> URL -> path -> cursor prefix ->
 * pattern (SNAPSHOT_ID_INVALID). */
static HoloRegionError classify_snapshot_id(const char *s) {
    if (is_mutable_token(s)) {
        return HOLO_REGION_ERR_MUTABLE_CURRENT_FORBIDDEN;
    }
    if (ident_url_text(s)) {
        return HOLO_REGION_ERR_URL_NOT_IDENTITY;
    }
    if (ident_path_text(s, 0)) {
        return HOLO_REGION_ERR_PATH_NOT_IDENTITY;
    }
    if (ident_cursor_prefix(s)) {
        return HOLO_REGION_ERR_CURSOR_NOT_IDENTITY;
    }
    if (!match_ident(s, 128)) {
        return HOLO_REGION_ERR_SNAPSHOT_ID_INVALID;
    }
    return HOLO_REGION_OK;
}

/* Writes a detail message naming the identity error for `what`. */
static void set_identity_err(char *detail, size_t detail_len, const char *what,
                             const char *value, HoloRegionError code) {
    const char *why;
    switch (code) {
    case HOLO_REGION_ERR_URL_NOT_IDENTITY:
        why = "a URL is not an identity";
        break;
    case HOLO_REGION_ERR_PATH_NOT_IDENTITY:
        why = "a path is not an identity";
        break;
    case HOLO_REGION_ERR_VOLUME_NOT_IDENTITY:
        why = "a chunk/volume name is not an identity";
        break;
    case HOLO_REGION_ERR_PART_NOT_IDENTITY:
        why = "a part name is not an identity";
        break;
    case HOLO_REGION_ERR_CURSOR_NOT_IDENTITY:
        why = "a call cursor is not an identity";
        break;
    case HOLO_REGION_ERR_MUTABLE_CURRENT_FORBIDDEN:
        why = "a mutable pointer is not an identity";
        break;
    default:
        why = "not a valid identity";
        break;
    }
    set_err(detail, detail_len, "%s '%s' rejected (%s): %s", what,
            value != NULL ? value : "", holo_region_error_name(code), why);
}

static int safe_relative_path(const char *p, size_t maxlen) {
    size_t n;
    const char *seg;
    if (p == NULL || p[0] == '\0') {
        return 0;
    }
    n = strlen(p);
    if (n > maxlen || p[0] == '/' || p[0] == '\\') {
        return 0;
    }
    if (strchr(p, ':') != NULL) {
        return 0;
    }
    seg = p;
    while (*seg != '\0') {
        const char *end = seg;
        size_t slen;
        while (*end != '\0' && *end != '/' && *end != '\\') {
            end++;
        }
        slen = (size_t)(end - seg);
        if (slen == 0 || (slen == 1 && seg[0] == '.') ||
            (slen == 2 && seg[0] == '.' && seg[1] == '.')) {
            return 0;
        }
        if (*end == '\0') {
            break;
        }
        seg = end + 1;
    }
    return 1;
}

static void join_path(char *out, size_t cap, const char *root, const char *rel) {
    if (root == NULL || root[0] == '\0') {
        snprintf(out, cap, "%s", rel);
        return;
    }
    snprintf(out, cap, "%s/%s", root, rel);
}

static int read_file_bytes(const char *path, unsigned char **out, size_t *out_len,
                           char *error, size_t error_len) {
    FILE *f;
    long size;
    unsigned char *buf;
    size_t got;
    f = holo_fopen(path, "rb");
    if (f == NULL) {
        set_err(error, error_len, "cannot open %s", path);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        set_err(error, error_len, "cannot seek %s", path);
        return -1;
    }
    size = ftell(f);
    if (size < 0) {
        fclose(f);
        set_err(error, error_len, "cannot size %s", path);
        return -1;
    }
    if ((unsigned long long)size > 64ULL * 1024ULL * 1024ULL) {
        fclose(f);
        set_err(error, error_len, "%s exceeds the 64 MiB per-file read limit", path);
        return -1;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        set_err(error, error_len, "cannot rewind %s", path);
        return -1;
    }
    buf = (unsigned char *)malloc((size_t)size + 1);
    if (buf == NULL) {
        fclose(f);
        set_err(error, error_len, "out of memory reading %s", path);
        return -1;
    }
    got = fread(buf, 1, (size_t)size, f);
    fclose(f);
    if (got != (size_t)size) {
        free(buf);
        set_err(error, error_len, "short read on %s", path);
        return -1;
    }
    buf[size] = '\0';
    *out = buf;
    *out_len = (size_t)size;
    return 0;
}

/* ========================================================================= */
/* DEFLATE / zlib inflater (puff-style, compact)                             */
/* ========================================================================= */

#define INF_MAXBITS 15
#define INF_MAXLCODES 286
#define INF_MAXDCODES 30
#define INF_MAXCODES (INF_MAXLCODES + INF_MAXDCODES + 2)

typedef struct InfHuff {
    short count[INF_MAXBITS + 1];
    short symbol[INF_MAXCODES];
} InfHuff;

typedef struct InfState {
    const unsigned char *in;
    size_t inlen;
    size_t incnt;
    unsigned long bitbuf;
    int bitcnt;
    unsigned char *out;
    size_t outlen;
    size_t outcnt;
} InfState;

static int inf_bits(InfState *s, int need, int *val) {
    unsigned long v = s->bitbuf;
    int cnt = s->bitcnt;
    while (cnt < need) {
        if (s->incnt >= s->inlen) {
            return -1;
        }
        v |= (unsigned long)s->in[s->incnt++] << cnt;
        cnt += 8;
    }
    s->bitbuf = v >> need;
    s->bitcnt = cnt - need;
    *val = (int)(v & ((1UL << need) - 1UL));
    return 0;
}

static int inf_construct(InfHuff *h, const short *length, int n) {
    short offs[INF_MAXBITS + 1];
    int len;
    int sym;
    int left;
    for (len = 0; len <= INF_MAXBITS; len++) {
        h->count[len] = 0;
    }
    for (sym = 0; sym < n; sym++) {
        if (length[sym] < 0 || length[sym] > INF_MAXBITS) {
            return -1;
        }
        h->count[length[sym]]++;
    }
    if (h->count[0] == n) {
        return 0;
    }
    left = 1;
    for (len = 1; len <= INF_MAXBITS; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) {
            return left;
        }
    }
    offs[1] = 0;
    for (len = 1; len < INF_MAXBITS; len++) {
        offs[len + 1] = (short)(offs[len] + h->count[len]);
    }
    for (sym = 0; sym < n; sym++) {
        if (length[sym] != 0) {
            h->symbol[offs[length[sym]]++] = (short)sym;
        }
    }
    return left;
}

static int inf_decode(InfState *s, const InfHuff *h, int *val) {
    int code = 0;
    int first = 0;
    int index = 0;
    int len;
    for (len = 1; len <= INF_MAXBITS; len++) {
        int b;
        int count;
        if (inf_bits(s, 1, &b) != 0) {
            return -1;
        }
        code |= b;
        count = h->count[len];
        if (code - count < first) {
            *val = h->symbol[index + (code - first)];
            return 0;
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -2;
}

static int inf_stored(InfState *s) {
    unsigned len;
    unsigned nlen;
    s->bitbuf = 0;
    s->bitcnt = 0;
    if (s->incnt + 4 > s->inlen) {
        return -1;
    }
    len = (unsigned)s->in[s->incnt] | ((unsigned)s->in[s->incnt + 1] << 8);
    nlen = (unsigned)s->in[s->incnt + 2] | ((unsigned)s->in[s->incnt + 3] << 8);
    s->incnt += 4;
    if (((len ^ 0xFFFFu) & 0xFFFFu) != nlen) {
        return -1;
    }
    if (s->incnt + len > s->inlen || s->outcnt + len > s->outlen) {
        return -1;
    }
    memcpy(s->out + s->outcnt, s->in + s->incnt, len);
    s->incnt += len;
    s->outcnt += len;
    return 0;
}

static int inf_codes(InfState *s, const InfHuff *lencode, const InfHuff *dcode) {
    static const short lens[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11, 13,
                                   15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
                                   67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const short lext[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                   2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const short dists[30] = {1,    2,    3,    4,    5,    7,    9,    13,
                                    17,   25,   33,   49,   65,   97,   129,  193,
                                    257,  385,  513,  769,  1025, 1537, 2049, 3073,
                                    4097, 6145, 8193, 12289, 16385, 24577};
    static const short dext[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6,
                                   6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    for (;;) {
        int sym;
        int dist;
        int extra;
        int dsym;
        int len;
        if (inf_decode(s, lencode, &sym) != 0) {
            return -1;
        }
        if (sym < 256) {
            if (s->outcnt >= s->outlen) {
                return -1;
            }
            s->out[s->outcnt++] = (unsigned char)sym;
        } else if (sym == 256) {
            return 0;
        } else {
            sym -= 257;
            if (sym >= 29) {
                return -1;
            }
            len = lens[sym];
            if (lext[sym] != 0) {
                if (inf_bits(s, lext[sym], &extra) != 0) {
                    return -1;
                }
                len += extra;
            }
            if (inf_decode(s, dcode, &dsym) != 0 || dsym >= 30) {
                return -1;
            }
            dist = dists[dsym];
            if (dext[dsym] != 0) {
                if (inf_bits(s, dext[dsym], &extra) != 0) {
                    return -1;
                }
                dist += extra;
            }
            if ((size_t)dist > s->outcnt || s->outcnt + (size_t)len > s->outlen) {
                return -1;
            }
            while (len-- > 0) {
                s->out[s->outcnt] = s->out[s->outcnt - (size_t)dist];
                s->outcnt++;
            }
        }
    }
}

static int inf_fixed(InfState *s) {
    short lengths[288];
    int sym;
    int err;
    InfHuff lencode;
    InfHuff dcode;
    for (sym = 0; sym < 144; sym++) {
        lengths[sym] = 8;
    }
    for (; sym < 256; sym++) {
        lengths[sym] = 9;
    }
    for (; sym < 280; sym++) {
        lengths[sym] = 7;
    }
    for (; sym < 288; sym++) {
        lengths[sym] = 8;
    }
    err = inf_construct(&lencode, lengths, 288);
    if (err < 0) {
        return -1;
    }
    for (sym = 0; sym < 32; sym++) {
        lengths[sym] = 5;
    }
    err = inf_construct(&dcode, lengths, 32);
    if (err < 0) {
        return -1;
    }
    return inf_codes(s, &lencode, &dcode);
}

static int inf_dynamic(InfState *s) {
    static const short order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5,
                                    11, 4, 12, 3, 13, 2, 14, 1, 15};
    short lengths[INF_MAXCODES];
    short clen[19];
    InfHuff clcode;
    InfHuff lencode;
    InfHuff dcode;
    int hlit;
    int hdist;
    int hclen;
    int i;
    int total;
    int err;
    int v;
    if (inf_bits(s, 5, &v) != 0) {
        return -1;
    }
    hlit = v + 257;
    if (inf_bits(s, 5, &v) != 0) {
        return -1;
    }
    hdist = v + 1;
    if (inf_bits(s, 4, &v) != 0) {
        return -1;
    }
    hclen = v + 4;
    if (hlit > INF_MAXLCODES || hdist > INF_MAXDCODES || hclen > 19) {
        return -1;
    }
    for (i = 0; i < 19; i++) {
        clen[i] = 0;
    }
    for (i = 0; i < hclen; i++) {
        if (inf_bits(s, 3, &v) != 0) {
            return -1;
        }
        clen[order[i]] = (short)v;
    }
    err = inf_construct(&clcode, clen, 19);
    if (err != 0) {
        return -1;
    }
    total = hlit + hdist;
    for (i = 0; i < total; i++) {
        lengths[i] = 0;
    }
    i = 0;
    while (i < total) {
        int c;
        if (inf_decode(s, &clcode, &c) != 0) {
            return -1;
        }
        if (c < 16) {
            lengths[i++] = (short)c;
        } else {
            int rep;
            short val = 0;
            if (c == 16) {
                if (i == 0) {
                    return -1;
                }
                val = lengths[i - 1];
                if (inf_bits(s, 2, &v) != 0) {
                    return -1;
                }
                rep = 3 + v;
            } else if (c == 17) {
                if (inf_bits(s, 3, &v) != 0) {
                    return -1;
                }
                rep = 3 + v;
            } else if (c == 18) {
                if (inf_bits(s, 7, &v) != 0) {
                    return -1;
                }
                rep = 11 + v;
            } else {
                return -1;
            }
            if (i + rep > total) {
                return -1;
            }
            while (rep-- > 0) {
                lengths[i++] = val;
            }
        }
    }
    err = inf_construct(&lencode, lengths, hlit);
    if (err < 0 || (err > 0 && hlit != lencode.count[0] + lencode.count[1])) {
        return -1;
    }
    err = inf_construct(&dcode, lengths + hlit, hdist);
    if (err < 0 || (err > 0 && hdist != dcode.count[0] + dcode.count[1])) {
        return -1;
    }
    return inf_codes(s, &lencode, &dcode);
}

static int inf_deflate(InfState *s) {
    int last;
    do {
        int type;
        if (inf_bits(s, 1, &last) != 0 || inf_bits(s, 2, &type) != 0) {
            return -1;
        }
        if (type == 0) {
            if (inf_stored(s) != 0) {
                return -1;
            }
        } else if (type == 1) {
            if (inf_fixed(s) != 0) {
                return -1;
            }
        } else if (type == 2) {
            if (inf_dynamic(s) != 0) {
                return -1;
            }
        } else {
            return -1;
        }
    } while (!last);
    return 0;
}

static uint32_t adler32_calc(const unsigned char *data, size_t len) {
    uint32_t a = 1;
    uint32_t b = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        a += data[i];
        if (a >= 65521u) {
            a -= 65521u;
        }
        b += a;
        if (b >= 65521u) {
            b -= 65521u;
        }
    }
    return (b << 16) | a;
}

/* zlib-wrapped DEFLATE to an exact-size output buffer. */
static int zlib_decompress_exact(const unsigned char *in, size_t inlen,
                                 size_t expected_out, unsigned char **out,
                                 size_t *out_len, char *error,
                                 size_t error_len) {
    InfState s;
    unsigned char *buf;
    unsigned cmf;
    unsigned flg;
    size_t trailer;
    uint32_t expect_adler;
    uint32_t got_adler;
    if (inlen < 6) {
        set_err(error, error_len, "zlib stream too short");
        return -1;
    }
    cmf = in[0];
    flg = in[1];
    if ((cmf & 0x0F) != 8 || (cmf >> 4) > 7 || (((unsigned)cmf << 8) | flg) % 31u != 0) {
        set_err(error, error_len, "bad zlib header");
        return -1;
    }
    if ((flg & 0x20) != 0) {
        set_err(error, error_len, "zlib preset dictionary unsupported");
        return -1;
    }
    buf = (unsigned char *)malloc(expected_out == 0 ? 1 : expected_out);
    if (buf == NULL) {
        set_err(error, error_len, "out of memory for inflate");
        return -1;
    }
    memset(&s, 0, sizeof(s));
    s.in = in + 2;
    s.inlen = inlen - 2;
    s.out = buf;
    s.outlen = expected_out;
    if (inf_deflate(&s) != 0 || s.outcnt != expected_out) {
        free(buf);
        set_err(error, error_len, "deflate stream invalid or wrong size");
        return -1;
    }
    trailer = s.incnt;
    if (trailer + 4 != s.inlen) {
        free(buf);
        set_err(error, error_len, "unexpected bytes after deflate stream");
        return -1;
    }
    expect_adler = ((uint32_t)s.in[trailer] << 24) | ((uint32_t)s.in[trailer + 1] << 16) |
                   ((uint32_t)s.in[trailer + 2] << 8) | (uint32_t)s.in[trailer + 3];
    got_adler = adler32_calc(buf, expected_out);
    if (expect_adler != got_adler) {
        free(buf);
        set_err(error, error_len, "zlib adler32 mismatch");
        return -1;
    }
    *out = buf;
    *out_len = expected_out;
    return 0;
}

/* ========================================================================= */
/* Minimal PNG decoder                                                       */
/* ========================================================================= */

static uint32_t be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint32_t crc32_buf(const unsigned char *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    for (i = 0; i < len; i++) {
        int k;
        crc ^= data[i];
        for (k = 0; k < 8; k++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
        }
    }
    return ~crc;
}

HoloRegionError holo_region_png_decode(const unsigned char *png, size_t len,
                                       unsigned char **rgb_out, size_t *rgb_len,
                                       long long *width, long long *height,
                                       char *error, size_t error_len) {
    size_t pos;
    size_t idat_len = 0;
    size_t idat_cap = 0;
    unsigned char *idat = NULL;
    int have_ihdr = 0;
    int have_iend = 0;
    unsigned long w = 0;
    unsigned long h = 0;
    size_t stride;
    size_t raw_len;
    unsigned char *raw = NULL;
    unsigned char *rgb = NULL;
    char detail[160];
    if (png == NULL || rgb_out == NULL || rgb_len == NULL || width == NULL ||
        height == NULL) {
        set_err(error, error_len, "null argument");
        return HOLO_REGION_ERR_INVALID_ARGUMENT;
    }
    *rgb_out = NULL;
    *rgb_len = 0;
    *width = 0;
    *height = 0;
    if (len < 8 || memcmp(png, "\x89PNG\r\n\x1a\n", 8) != 0) {
        set_err(error, error_len, "not a PNG signature");
        return HOLO_REGION_ERR_IMAGE_DECODE;
    }
    pos = 8;
    while (pos + 12 <= len) {
        uint32_t clen = be32(png + pos);
        const unsigned char *type = png + pos + 4;
        const unsigned char *data = png + pos + 8;
        uint32_t crc;
        if ((size_t)clen > len - pos - 12) {
            set_err(error, error_len, "PNG chunk overruns file");
            free(idat);
            return HOLO_REGION_ERR_IMAGE_DECODE;
        }
        crc = be32(png + pos + 8 + clen);
        if (crc32_buf(type, (size_t)clen + 4) != crc) {
            set_err(error, error_len, "PNG chunk CRC mismatch");
            free(idat);
            return HOLO_REGION_ERR_IMAGE_DECODE;
        }
        if (memcmp(type, "IHDR", 4) == 0) {
            if (have_ihdr || clen != 13) {
                set_err(error, error_len, "bad IHDR");
                free(idat);
                return HOLO_REGION_ERR_IMAGE_DECODE;
            }
            w = be32(data);
            h = be32(data + 4);
            if (w == 0 || h == 0 || w > (1UL << 20) || h > (1UL << 20)) {
                set_err(error, error_len, "unsupported PNG dimensions");
                free(idat);
                return HOLO_REGION_ERR_IMAGE_DECODE;
            }
            if (data[8] != 8 || data[9] != 2) {
                set_err(error, error_len, "PNG must be 8-bit RGB (colour type 2)");
                free(idat);
                return HOLO_REGION_ERR_IMAGE_DECODE;
            }
            if (data[10] != 0 || data[11] != 0 || data[12] != 0) {
                set_err(error, error_len, "PNG compression/filter/interlace unsupported");
                free(idat);
                return HOLO_REGION_ERR_IMAGE_DECODE;
            }
            have_ihdr = 1;
        } else if (memcmp(type, "IDAT", 4) == 0) {
            if (!have_ihdr) {
                set_err(error, error_len, "IDAT before IHDR");
                free(idat);
                return HOLO_REGION_ERR_IMAGE_DECODE;
            }
            if (clen > 0) {
                if (idat_len + clen > idat_cap) {
                    size_t ncap = idat_cap == 0 ? 4096 : idat_cap;
                    unsigned char *nb;
                    while (ncap < idat_len + clen) {
                        ncap *= 2;
                    }
                    nb = (unsigned char *)realloc(idat, ncap);
                    if (nb == NULL) {
                        free(idat);
                        set_err(error, error_len, "out of memory for IDAT");
                        return HOLO_REGION_ERR_OUT_OF_MEMORY;
                    }
                    idat = nb;
                    idat_cap = ncap;
                }
                memcpy(idat + idat_len, data, clen);
                idat_len += clen;
            }
        } else if (memcmp(type, "IEND", 4) == 0) {
            if (clen != 0) {
                set_err(error, error_len, "bad IEND");
                free(idat);
                return HOLO_REGION_ERR_IMAGE_DECODE;
            }
            have_iend = 1;
            pos += 12 + (size_t)clen;
            break;
        } else if ((type[0] & 0x20) != 0) {
            /* Ancillary chunk: CRC verified above, contents ignored. */
        } else {
            set_err(error, error_len, "unsupported critical PNG chunk");
            free(idat);
            return HOLO_REGION_ERR_IMAGE_DECODE;
        }
        pos += 12 + (size_t)clen;
    }
    if (!have_ihdr || !have_iend || pos != len || idat_len == 0) {
        set_err(error, error_len, "truncated or trailing PNG data");
        free(idat);
        return HOLO_REGION_ERR_IMAGE_DECODE;
    }
    if (w > SIZE_MAX / 3 / h) {
        set_err(error, error_len, "PNG dimensions overflow");
        free(idat);
        return HOLO_REGION_ERR_IMAGE_DECODE;
    }
    stride = (size_t)w * 3;
    if ((size_t)h > SIZE_MAX / (stride + 1)) {
        set_err(error, error_len, "PNG dimensions overflow");
        free(idat);
        return HOLO_REGION_ERR_IMAGE_DECODE;
    }
    raw_len = (stride + 1) * (size_t)h;
    if (zlib_decompress_exact(idat, idat_len, raw_len, &raw, &raw_len, detail,
                              sizeof(detail)) != 0) {
        free(idat);
        set_err(error, error_len, "PNG zlib: %s", detail);
        return HOLO_REGION_ERR_IMAGE_DECODE;
    }
    free(idat);
    rgb = (unsigned char *)malloc(stride * (size_t)h);
    if (rgb == NULL) {
        free(raw);
        set_err(error, error_len, "out of memory for RGB");
        return HOLO_REGION_ERR_OUT_OF_MEMORY;
    }
    {
        unsigned long y;
        unsigned char *prev = NULL;
        size_t off = 0;
        for (y = 0; y < h; y++) {
            unsigned char filter = raw[off];
            const unsigned char *line = raw + off + 1;
            unsigned char *dst = rgb + (size_t)y * stride;
            size_t i;
            off += stride + 1;
            if (filter == 0) {
                memcpy(dst, line, stride);
            } else if (filter == 1) {
                for (i = 0; i < stride; i++) {
                    unsigned char left = i >= 3 ? dst[i - 3] : 0;
                    dst[i] = (unsigned char)(line[i] + left);
                }
            } else if (filter == 2) {
                for (i = 0; i < stride; i++) {
                    unsigned char up = prev != NULL ? prev[i] : 0;
                    dst[i] = (unsigned char)(line[i] + up);
                }
            } else if (filter == 3) {
                for (i = 0; i < stride; i++) {
                    unsigned int a = i >= 3 ? dst[i - 3] : 0;
                    unsigned int b = prev != NULL ? prev[i] : 0;
                    dst[i] = (unsigned char)(line[i] + ((a + b) >> 1));
                }
            } else if (filter == 4) {
                for (i = 0; i < stride; i++) {
                    int a = i >= 3 ? dst[i - 3] : 0;
                    int b = prev != NULL ? prev[i] : 0;
                    int c = (i >= 3 && prev != NULL) ? prev[i - 3] : 0;
                    int pa = b - c;
                    int pb = a - c;
                    int pc = a + b - 2 * c;
                    int pr;
                    if (pa < 0) {
                        pa = -pa;
                    }
                    if (pb < 0) {
                        pb = -pb;
                    }
                    if (pc < 0) {
                        pc = -pc;
                    }
                    if (pa <= pb && pa <= pc) {
                        pr = a;
                    } else if (pb <= pc) {
                        pr = b;
                    } else {
                        pr = c;
                    }
                    dst[i] = (unsigned char)(line[i] + pr);
                }
            } else {
                free(raw);
                free(rgb);
                set_err(error, error_len, "unsupported PNG filter %u", (unsigned)filter);
                return HOLO_REGION_ERR_IMAGE_DECODE;
            }
            prev = dst;
        }
    }
    free(raw);
    *rgb_out = rgb;
    *rgb_len = stride * (size_t)h;
    *width = (long long)w;
    *height = (long long)h;
    return HOLO_REGION_OK;
}

/* ========================================================================= */
/* Internal table structures                                                 */
/* ========================================================================= */

typedef struct RegionRowInternal {
    char region[129];
    char doc[64];
    long long page;
    long long line_start;
    long long line_end;
    long long x;
    long long y;
    long long w;
    long long h;
    char precision[16];
    long long text_col_start;
    long long text_col_end;
    char text_sha256[65];
    long long text_bytes;
    unsigned char *text;
    size_t row_first;
    size_t row_last;
} RegionRowInternal;

typedef struct PageImageInternal {
    long long page;
    int has_doc;
    char doc[64];
    char object[129];
    char path[512];
    char encoding[16];
    long long width;
    long long height;
    long long bytes;
    char sha256[65];
    char rgb_sha256[65];
} PageImageInternal;

typedef struct RegionImageInternal {
    char region[129];
    char path[512];
    long long bytes;
    char sha256[65];
} RegionImageInternal;

typedef struct TextRowInternal {
    long long page;
    long long line_start;
    long long line_end;
    long long text_start;
    long long text_end;
    char doc[64];
    char region[129];
} TextRowInternal;

struct HoloRegionMap {
    char repo[65];
    char repo_kind[16];
    char unit[65];
    char generation[128];
    char snapshot[129];
    int has_snapshot;
    char retention[32];
    char precision[16];
    char table_sha256[65];
    char text_sha256[65];
    long long text_bytes;
    char text_source[32];
    char text_path[512];
    unsigned char *text;
    size_t text_len;
    RegionRowInternal *regions;
    size_t region_count;
    PageImageInternal *pages;
    size_t page_count;
    RegionImageInternal *region_images;
    size_t region_image_count;
    TextRowInternal *rows;
    size_t row_count;
    char repo_status[16];
    char root_dir[R_MAX_PATH];
    int has_root;
    const HoloObjRefRegistry *registry;
    char registry_snapshot[129];
};

static void map_free(HoloRegionMap *map) {
    size_t i;
    if (map == NULL) {
        return;
    }
    if (map->regions != NULL) {
        for (i = 0; i < map->region_count; i++) {
            free(map->regions[i].text);
        }
        free(map->regions);
    }
    free(map->pages);
    free(map->region_images);
    free(map->rows);
    free(map->text);
    memset(map, 0, sizeof(*map));
}

/* ========================================================================= */
/* JSON helpers                                                              */
/* ========================================================================= */

/* 1 when `key` looks like a claim of character/word/line boxes. */
static int precision_claim_name(const char *key) {
    static const char *const names[] = {
        "char_box",     "char_boxes",  "character_box", "character_boxes",
        "word_box",     "word_boxes",  "line_box",      "line_boxes",
        "glyph_box",    "glyph_boxes", "bbox",          "bounding_box",
        "char_rect",    "word_rect",   "line_rect",     "char_rects",
        "word_rects",   "line_rects",  "text_boxes",    "per_char_boxes"};
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strcmp(key, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Returns 1 when an unknown key exists; writes its name. */
static int find_unknown_key(const HoloJsonValue *obj, const char *const *allowed,
                            size_t allowed_count, const char **bad_key) {
    size_t i;
    size_t n = holo_json_size(obj);
    for (i = 0; i < n; i++) {
        const char *key = holo_json_key(obj, i);
        size_t j;
        int ok = 0;
        for (j = 0; j < allowed_count; j++) {
            if (strcmp(key, allowed[j]) == 0) {
                ok = 1;
                break;
            }
        }
        if (!ok) {
            if (bad_key != NULL) {
                *bad_key = key;
            }
            return 1;
        }
    }
    return 0;
}

/* Copy a JSON string; returns 0 ok, -1 not a string, -2 embedded NUL, -3 too
 * long. */
static int jstr(const HoloJsonValue *v, char *out, size_t cap) {
    const char *s;
    size_t len = 0;
    if (v == NULL || holo_json_type(v) != HOLO_JSON_STRING) {
        return -1;
    }
    s = holo_json_get_string(v, &len);
    if (s == NULL) {
        return -1;
    }
    if (len != strlen(s)) {
        return -2;
    }
    if (len + 1 > cap) {
        return -3;
    }
    memcpy(out, s, len + 1);
    return 0;
}

static int jint(const HoloJsonValue *v, long long *out) {
    if (v == NULL || holo_json_type(v) != HOLO_JSON_INTEGER) {
        return 0;
    }
    return holo_json_get_integer(v, out);
}

/* Fetches a required string field. */
static HoloRegionError req_str(const HoloJsonValue *obj, const char *key,
                               char *out, size_t cap, char *detail,
                               size_t detail_len) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    int r;
    if (v == NULL) {
        set_err(detail, detail_len, "missing field '%s'", key);
        return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
    }
    r = jstr(v, out, cap);
    if (r == -1) {
        set_err(detail, detail_len, "field '%s' is not a string", key);
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    if (r == -2) {
        set_err(detail, detail_len, "field '%s' contains NUL", key);
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    if (r == -3) {
        set_err(detail, detail_len, "field '%s' too long", key);
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    return HOLO_REGION_OK;
}

/* Fetches an optional string field; `*present` is set. */
static HoloRegionError opt_str(const HoloJsonValue *obj, const char *key,
                               char *out, size_t cap, int *present,
                               char *detail, size_t detail_len) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    int r;
    *present = 0;
    if (v == NULL) {
        return HOLO_REGION_OK;
    }
    r = jstr(v, out, cap);
    if (r != 0) {
        set_err(detail, detail_len, "field '%s' is not a valid string", key);
        return r == -2 ? HOLO_REGION_ERR_REF_TYPE_INVALID
                       : (r == -3 ? HOLO_REGION_ERR_TABLE_CORRUPT
                                  : HOLO_REGION_ERR_REF_TYPE_INVALID);
    }
    *present = 1;
    return HOLO_REGION_OK;
}

static HoloRegionError req_int(const HoloJsonValue *obj, const char *key,
                               long long *out, char *detail, size_t detail_len) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    if (v == NULL) {
        set_err(detail, detail_len, "missing field '%s'", key);
        return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
    }
    if (!jint(v, out)) {
        set_err(detail, detail_len, "field '%s' is not an integer", key);
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    return HOLO_REGION_OK;
}

static HoloRegionError req_bool(const HoloJsonValue *obj, const char *key,
                                int *out, char *detail, size_t detail_len) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    if (v == NULL) {
        set_err(detail, detail_len, "missing field '%s'", key);
        return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
    }
    if (!holo_json_get_bool(v, out)) {
        set_err(detail, detail_len, "field '%s' is not a boolean", key);
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    return HOLO_REGION_OK;
}

/* Closed-object check: unknown keys are REF_FIELD_UNKNOWN, except names that
 * claim finer-than-block boxes which are PRECISION_CLAIM_VIOLATION. */
static HoloRegionError check_closed(const HoloJsonValue *obj,
                                    const char *const *allowed,
                                    size_t allowed_count, const char *what,
                                    char *detail, size_t detail_len) {
    const char *bad = NULL;
    if (!find_unknown_key(obj, allowed, allowed_count, &bad)) {
        return HOLO_REGION_OK;
    }
    if (precision_claim_name(bad)) {
        set_err(detail, detail_len,
                "%s carries precision claim field '%s' but only block rectangles are declared",
                what, bad);
        return HOLO_REGION_ERR_PRECISION_CLAIM_VIOLATION;
    }
    set_err(detail, detail_len, "unknown field '%s' in %s", bad, what);
    return HOLO_REGION_ERR_REF_FIELD_UNKNOWN;
}

/* ========================================================================= */
/* Table parsing                                                             */
/* ========================================================================= */

static const char *const COORD_KEYS[] = {"color", "origin", "unit", "x_increases",
                                        "y_increases"};
static const char *const VERSION_KEYS[] = {"generation", "kind", "snapshot", "unit"};
static const char *const TEXT_KEYS[] = {"bytes", "encoding", "line_ending", "path",
                                        "sha256", "source"};
static const char *const TOP_KEYS[] = {"coordinate_space", "format", "image_retention",
                                       "no_character_boxes", "page_images", "precision",
                                       "region_images", "regions", "repo", "repo_kind",
                                       "text", "text_version"};
static const char *const REGION_KEYS[] = {"doc", "line_end", "line_start", "page",
                                          "precision", "rect", "region"};
static const char *const PAGE_KEYS[] = {"bytes", "doc", "encoding", "height", "object",
                                        "page", "path", "rgb_sha256", "sha256", "width"};
static const char *const RIMG_KEYS[] = {"bytes", "encoding", "path", "region", "sha256"};

static HoloRegionError parse_coordinate_space(const HoloJsonValue *obj,
                                              char *detail, size_t detail_len) {
    static const struct {
        const char *key;
        const char *value;
    } expect[5] = {{"origin", "top-left"},
                   {"x_increases", "right"},
                   {"y_increases", "down"},
                   {"unit", "pixel"},
                   {"color", "RGB888"}};
    size_t i;
    if (obj == NULL) {
        set_err(detail, detail_len, "missing field 'coordinate_space'");
        return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
    }
    if (holo_json_type(obj) != HOLO_JSON_OBJECT) {
        set_err(detail, detail_len, "field 'coordinate_space' is not an object");
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    {
        HoloRegionError e = check_closed(obj, COORD_KEYS, 5, "coordinate_space", detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
    }
    for (i = 0; i < 5; i++) {
        char buf[32];
        HoloRegionError e = req_str(obj, expect[i].key, buf, sizeof(buf), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (strcmp(buf, expect[i].value) != 0) {
            set_err(detail, detail_len,
                    "coordinate_space.%s=%s; only top-left/right/down/pixel/RGB888 is valid",
                    expect[i].key, buf);
            return HOLO_REGION_ERR_COORDINATE_SPACE_INVALID;
        }
    }
    return HOLO_REGION_OK;
}

static HoloRegionError parse_text_version(const HoloJsonValue *obj,
                                          HoloRegionMap *map, char *detail,
                                          size_t detail_len) {
    char kind[32];
    char unit[80];
    char generation[160];
    char snapshot[160];
    int has_snapshot = 0;
    HoloRegionError e;
    if (obj == NULL) {
        set_err(detail, detail_len, "missing field 'text_version'");
        return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
    }
    if (holo_json_type(obj) != HOLO_JSON_OBJECT) {
        set_err(detail, detail_len, "field 'text_version' is not an object");
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    e = check_closed(obj, VERSION_KEYS, 4, "text_version", detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    e = req_str(obj, "kind", kind, sizeof(kind), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    if (strcmp(kind, "generation") != 0 && strcmp(kind, "snapshot") != 0) {
        set_err(detail, detail_len, "text_version.kind '%s' is not generation/snapshot", kind);
        return HOLO_REGION_ERR_VERSION_KIND_FORBIDDEN;
    }
    e = req_str(obj, "unit", unit, sizeof(unit), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    if (!match_lower_ident(unit, 64)) {
        set_err(detail, detail_len, "text_version.unit '%s' is not a valid unit id", unit);
        return HOLO_REGION_ERR_UNIT_UNKNOWN;
    }
    e = req_str(obj, "generation", generation, sizeof(generation), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    if (is_mutable_token(generation)) {
        set_err(detail, detail_len, "text_version.generation is a mutable token");
        return HOLO_REGION_ERR_MUTABLE_CURRENT_FORBIDDEN;
    }
    if (!match_generation(generation)) {
        set_err(detail, detail_len, "text_version.generation '%s' is not gen-NNNN", generation);
        return HOLO_REGION_ERR_GENERATION_ID_INVALID;
    }
    e = opt_str(obj, "snapshot", snapshot, sizeof(snapshot), &has_snapshot, detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    /* Identity guard first (K1 section 2.2(4): forbidden forms are rejected
     * with their dedicated codes before mode/field-consistency checks). */
    if (has_snapshot) {
        HoloRegionError se = classify_snapshot_id(snapshot);
        if (se != HOLO_REGION_OK) {
            set_identity_err(detail, detail_len, "text_version.snapshot", snapshot, se);
            return se;
        }
    }
    if (strcmp(kind, "snapshot") == 0) {
        if (!has_snapshot) {
            set_err(detail, detail_len, "text_version.kind=snapshot requires 'snapshot'");
            return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
        }
    } else if (has_snapshot) {
        set_err(detail, detail_len, "text_version.snapshot is only valid with kind=snapshot");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    copy_cstr(map->unit, sizeof(map->unit), unit);
    copy_cstr(map->generation, sizeof(map->generation), generation);
    map->has_snapshot = has_snapshot;
    if (has_snapshot) {
        copy_cstr(map->snapshot, sizeof(map->snapshot), snapshot);
    }
    return HOLO_REGION_OK;
}

static HoloRegionError parse_text_decl(const HoloJsonValue *obj, HoloRegionMap *map,
                                       char *detail, size_t detail_len) {
    char source[32];
    char encoding[32];
    char line_ending[32];
    char path[512];
    char sha[80];
    long long bytes;
    int has_path = 0;
    HoloRegionError e;
    if (obj == NULL) {
        set_err(detail, detail_len, "missing field 'text'");
        return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
    }
    if (holo_json_type(obj) != HOLO_JSON_OBJECT) {
        set_err(detail, detail_len, "field 'text' is not an object");
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    e = check_closed(obj, TEXT_KEYS, 6, "text", detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    e = req_str(obj, "source", source, sizeof(source), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    if (strcmp(source, "pages") != 0) {
        set_err(detail, detail_len, "text.source '%s' unsupported; v1 requires 'pages'", source);
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    e = req_str(obj, "encoding", encoding, sizeof(encoding), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    if (strcmp(encoding, "utf-8") != 0) {
        set_err(detail, detail_len, "text.encoding must be utf-8");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    e = req_str(obj, "line_ending", line_ending, sizeof(line_ending), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    if (strcmp(line_ending, "crlf") != 0) {
        set_err(detail, detail_len, "text.line_ending must be crlf (K1 section 5.1 row layout)");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    e = req_int(obj, "bytes", &bytes, detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    if (bytes <= 0 || bytes > (long long)R_MAX_PATH * 1024 * 1024) {
        set_err(detail, detail_len, "text.bytes out of range");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    e = req_str(obj, "sha256", sha, sizeof(sha), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    if (!hex64_valid(sha)) {
        set_err(detail, detail_len, "text.sha256 is not 64 lowercase hex");
        return HOLO_REGION_ERR_DIGEST_FORMAT_INVALID;
    }
    e = opt_str(obj, "path", path, sizeof(path), &has_path, detail, detail_len);
    if (e != HOLO_REGION_OK) {
        return e;
    }
    if (has_path && !safe_relative_path(path, 511)) {
        set_err(detail, detail_len, "text.path must be a safe relative path");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    copy_cstr(map->text_source, sizeof(map->text_source), source);
    copy_cstr(map->text_sha256, sizeof(map->text_sha256), sha);
    map->text_bytes = bytes;
    if (has_path) {
        copy_cstr(map->text_path, sizeof(map->text_path), path);
    }
    return HOLO_REGION_OK;
}

static HoloRegionError parse_region_images(const HoloJsonValue *arr,
                                           HoloRegionMap *map, char *detail,
                                           size_t detail_len) {
    size_t i;
    if (arr == NULL) {
        set_err(detail, detail_len, "missing field 'region_images'");
        return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
    }
    if (holo_json_type(arr) != HOLO_JSON_ARRAY) {
        set_err(detail, detail_len, "field 'region_images' is not an array");
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    for (i = 0; i < holo_json_size(arr); i++) {
        const HoloJsonValue *item = holo_json_at(arr, i);
        RegionImageInternal *ri;
        RegionRowInternal *row = NULL;
        HoloRegionError e;
        char encoding[24];
        int has_encoding = 0;
        char region[129];
        char path[512];
        char sha[80];
        long long bytes;
        size_t k;
        if (holo_json_type(item) != HOLO_JSON_OBJECT) {
            set_err(detail, detail_len, "region_images[%zu] is not an object", i);
            return HOLO_REGION_ERR_REF_TYPE_INVALID;
        }
        e = check_closed(item, RIMG_KEYS, 5, "region_images[]", detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        e = req_str(item, "region", region, sizeof(region), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        {
            HoloRegionError ae = classify_object_id(region);
            if (ae != HOLO_REGION_OK && ae != HOLO_REGION_ERR_OBJECT_ID_INVALID) {
                set_identity_err(detail, detail_len, "region_images[].region", region, ae);
                return ae;
            }
        }
        e = req_str(item, "path", path, sizeof(path), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (!safe_relative_path(path, 511)) {
            set_err(detail, detail_len, "region_images[%zu].path must be relative", i);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = opt_str(item, "encoding", encoding, sizeof(encoding), &has_encoding, detail,
                    detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (!has_encoding) {
            copy_cstr(encoding, sizeof(encoding), "raw-rgb888");
        }
        if (strcmp(encoding, "raw-rgb888") != 0) {
            set_err(detail, detail_len,
                    "region_images[%zu].encoding '%s' unsupported (v1: raw-rgb888)", i, encoding);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = req_int(item, "bytes", &bytes, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        e = req_str(item, "sha256", sha, sizeof(sha), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (!hex64_valid(sha)) {
            set_err(detail, detail_len, "region_images[%zu].sha256 is not 64 lowercase hex", i);
            return HOLO_REGION_ERR_DIGEST_FORMAT_INVALID;
        }
        for (k = 0; k < map->region_count; k++) {
            if (strcmp(map->regions[k].region, region) == 0) {
                row = &map->regions[k];
                break;
            }
        }
        if (row == NULL) {
            set_err(detail, detail_len, "region_images[%zu] references unknown region '%s'", i,
                    region);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        {
            long long expect = 0;
            if (!rect_pixel_bytes(row->w, row->h, &expect)) {
                set_err(detail, detail_len,
                        "region_images[%zu]: region '%s' rect w*h*3 is not representable", i,
                        region);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
            if (bytes != expect) {
                set_err(detail, detail_len,
                        "region_images[%zu].bytes=%lld must equal w*h*3=%lld for region '%s'", i,
                        bytes, expect, region);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
        }
        for (k = 0; k < map->region_image_count; k++) {
            if (strcmp(map->region_images[k].region, region) == 0) {
                set_err(detail, detail_len, "duplicate region_images entry for '%s'", region);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
        }
        {
            RegionImageInternal *grown = (RegionImageInternal *)realloc(
                map->region_images,
                (map->region_image_count + 1) * sizeof(RegionImageInternal));
            if (grown == NULL) {
                set_err(detail, detail_len, "out of memory");
                return HOLO_REGION_ERR_OUT_OF_MEMORY;
            }
            map->region_images = grown;
        }
        ri = &map->region_images[map->region_image_count];
        memset(ri, 0, sizeof(*ri));
        copy_cstr(ri->region, sizeof(ri->region), region);
        copy_cstr(ri->path, sizeof(ri->path), path);
        copy_cstr(ri->sha256, sizeof(ri->sha256), sha);
        ri->bytes = bytes;
        map->region_image_count++;
    }
    if (strcmp(map->retention, HOLO_REGION_RETENTION_TEXT_ONLY) == 0 &&
        map->region_image_count > 0) {
        set_err(detail, detail_len, "text-only retention must not declare region_images");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    return HOLO_REGION_OK;
}

static HoloRegionError parse_page_images(const HoloJsonValue *arr,
                                         HoloRegionMap *map, char *detail,
                                         size_t detail_len) {
    size_t i;
    if (arr == NULL) {
        set_err(detail, detail_len, "missing field 'page_images'");
        return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
    }
    if (holo_json_type(arr) != HOLO_JSON_ARRAY) {
        set_err(detail, detail_len, "field 'page_images' is not an array");
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    if (strcmp(map->retention, HOLO_REGION_RETENTION_TEXT_ONLY) == 0 && holo_json_size(arr) > 0) {
        set_err(detail, detail_len, "text-only retention must not declare page_images");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    if (strcmp(map->retention, HOLO_REGION_RETENTION_REGION_ONLY) == 0 &&
        holo_json_size(arr) > 0) {
        set_err(detail, detail_len, "region-only retention must not declare page_images");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    for (i = 0; i < holo_json_size(arr); i++) {
        const HoloJsonValue *item = holo_json_at(arr, i);
        PageImageInternal pi;
        HoloRegionError e;
        char encoding[24];
        char path[512];
        char sha[80];
        char rgb_sha[80];
        char doc[64];
        char object[129];
        int has_doc = 0;
        int has_object = 0;
        long long page;
        long long width;
        long long height;
        long long bytes;
        size_t k;
        int have_page = 0;
        if (holo_json_type(item) != HOLO_JSON_OBJECT) {
            set_err(detail, detail_len, "page_images[%zu] is not an object", i);
            return HOLO_REGION_ERR_REF_TYPE_INVALID;
        }
        e = check_closed(item, PAGE_KEYS, 10, "page_images[]", detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        memset(&pi, 0, sizeof(pi));
        e = req_int(item, "page", &page, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (page <= 0) {
            set_err(detail, detail_len, "page_images[%zu].page must be positive", i);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = req_str(item, "encoding", encoding, sizeof(encoding), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (strcmp(encoding, "png") != 0 && strcmp(encoding, "raw-rgb888") != 0) {
            set_err(detail, detail_len, "page_images[%zu].encoding '%s' unsupported", i, encoding);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = req_str(item, "path", path, sizeof(path), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (!safe_relative_path(path, 511)) {
            set_err(detail, detail_len, "page_images[%zu].path must be relative", i);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = req_int(item, "bytes", &bytes, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (bytes <= 0) {
            set_err(detail, detail_len, "page_images[%zu].bytes must be positive", i);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = req_int(item, "width", &width, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        e = req_int(item, "height", &height, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (width <= 0 || height <= 0 || width > (1LL << 20) || height > (1LL << 20)) {
            set_err(detail, detail_len, "page_images[%zu] has bad dimensions", i);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = req_str(item, "sha256", sha, sizeof(sha), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (!hex64_valid(sha)) {
            set_err(detail, detail_len, "page_images[%zu].sha256 is not 64 lowercase hex", i);
            return HOLO_REGION_ERR_DIGEST_FORMAT_INVALID;
        }
        e = req_str(item, "rgb_sha256", rgb_sha, sizeof(rgb_sha), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (!hex64_valid(rgb_sha)) {
            set_err(detail, detail_len, "page_images[%zu].rgb_sha256 is not 64 lowercase hex", i);
            return HOLO_REGION_ERR_DIGEST_FORMAT_INVALID;
        }
        e = opt_str(item, "doc", doc, sizeof(doc), &has_doc, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (has_doc && !match_ident(doc, 63)) {
            set_err(detail, detail_len, "page_images[%zu].doc invalid", i);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = opt_str(item, "object", object, sizeof(object), &has_object, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (has_object) {
            HoloRegionError ae = classify_object_id(object);
            if (ae != HOLO_REGION_OK) {
                if (ae == HOLO_REGION_ERR_OBJECT_ID_INVALID) {
                    set_err(detail, detail_len, "page_images[%zu].object '%s' invalid", i,
                            object);
                } else {
                    set_identity_err(detail, detail_len, "page_images[].object", object, ae);
                }
                return ae;
            }
        } else if (page <= 999999) {
            snprintf(object, sizeof(object), "page-%04lld", page);
        } else {
            set_err(detail, detail_len, "page_images[%zu].page too large for default object", i);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        if (strcmp(encoding, "raw-rgb888") == 0) {
            long long raw_bytes = 0;
            if (!rect_pixel_bytes(width, height, &raw_bytes) || bytes != raw_bytes) {
                set_err(detail, detail_len, "page_images[%zu]: raw bytes != w*h*3", i);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
            if (strcmp(sha, rgb_sha) != 0) {
                set_err(detail, detail_len, "page_images[%zu]: raw sha256 must equal rgb_sha256",
                        i);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
        }
        for (k = 0; k < map->page_count; k++) {
            if (map->pages[k].page == page) {
                set_err(detail, detail_len, "duplicate page_images entry for page %lld", page);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
        }
        (void)have_page;
        {
            PageImageInternal *grown = (PageImageInternal *)realloc(
                map->pages, (map->page_count + 1) * sizeof(PageImageInternal));
            if (grown == NULL) {
                set_err(detail, detail_len, "out of memory");
                return HOLO_REGION_ERR_OUT_OF_MEMORY;
            }
            map->pages = grown;
        }
        pi.page = page;
        pi.has_doc = has_doc;
        copy_cstr(pi.doc, sizeof(pi.doc), doc);
        copy_cstr(pi.object, sizeof(pi.object), object);
        copy_cstr(pi.path, sizeof(pi.path), path);
        copy_cstr(pi.encoding, sizeof(pi.encoding), encoding);
        pi.width = width;
        pi.height = height;
        pi.bytes = bytes;
        copy_cstr(pi.sha256, sizeof(pi.sha256), sha);
        copy_cstr(pi.rgb_sha256, sizeof(pi.rgb_sha256), rgb_sha);
        map->pages[map->page_count++] = pi;
    }
    return HOLO_REGION_OK;
}

static int region_cmp(const void *a, const void *b) {
    const RegionRowInternal *ra = (const RegionRowInternal *)a;
    const RegionRowInternal *rb = (const RegionRowInternal *)b;
    if (ra->line_start < rb->line_start) {
        return -1;
    }
    if (ra->line_start > rb->line_start) {
        return 1;
    }
    return strcmp(ra->region, rb->region);
}

static HoloRegionError parse_regions(const HoloJsonValue *arr, HoloRegionMap *map,
                                     char *detail, size_t detail_len) {
    size_t i;
    if (arr == NULL) {
        set_err(detail, detail_len, "missing field 'regions'");
        return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
    }
    if (holo_json_type(arr) != HOLO_JSON_ARRAY) {
        set_err(detail, detail_len, "field 'regions' is not an array");
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    for (i = 0; i < holo_json_size(arr); i++) {
        const HoloJsonValue *item = holo_json_at(arr, i);
        RegionRowInternal row;
        HoloRegionError e;
        char region[129];
        char doc[64];
        char precision[24];
        long long page;
        long long line_start;
        long long line_end;
        long long rect[4];
        const HoloJsonValue *rv;
        size_t j;
        int rank;
        if (holo_json_type(item) != HOLO_JSON_OBJECT) {
            set_err(detail, detail_len, "regions[%zu] is not an object", i);
            return HOLO_REGION_ERR_REF_TYPE_INVALID;
        }
        e = check_closed(item, REGION_KEYS, 7, "regions[]", detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        memset(&row, 0, sizeof(row));
        e = req_str(item, "region", region, sizeof(region), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        {
            HoloRegionError ae = classify_object_id(region);
            if (ae != HOLO_REGION_OK) {
                if (ae == HOLO_REGION_ERR_OBJECT_ID_INVALID) {
                    set_err(detail, detail_len,
                            "regions[%zu].region '%s' is not a valid object id", i, region);
                } else {
                    set_identity_err(detail, detail_len, "regions[].region", region, ae);
                }
                return ae;
            }
        }
        e = req_str(item, "doc", doc, sizeof(doc), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (!match_ident(doc, 63)) {
            set_err(detail, detail_len, "regions[%zu].doc '%s' invalid", i, doc);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = req_int(item, "page", &page, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (page <= 0) {
            set_err(detail, detail_len, "regions[%zu].page must be positive", i);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        e = req_int(item, "line_start", &line_start, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        e = req_int(item, "line_end", &line_end, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (line_start < 0 || line_end <= line_start) {
            set_err(detail, detail_len, "regions[%zu] line span [%lld,%lld) invalid", i,
                    line_start, line_end);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        rv = holo_json_get(item, "rect");
        if (rv == NULL) {
            set_err(detail, detail_len, "regions[%zu] missing 'rect'", i);
            return HOLO_REGION_ERR_REF_FIELD_REQUIRED;
        }
        if (holo_json_type(rv) != HOLO_JSON_ARRAY || holo_json_size(rv) != 4) {
            set_err(detail, detail_len, "regions[%zu].rect must be [x,y,w,h]", i);
            return HOLO_REGION_ERR_RECT_INVALID;
        }
        for (j = 0; j < 4; j++) {
            if (!jint(holo_json_at(rv, j), &rect[j])) {
                set_err(detail, detail_len, "regions[%zu].rect[%zu] is not an integer", i, j);
                return HOLO_REGION_ERR_RECT_INVALID;
            }
        }
        if (rect[0] < 0 || rect[1] < 0 || rect[2] <= 0 || rect[3] <= 0) {
            set_err(detail, detail_len, "regions[%zu].rect values invalid", i);
            return HOLO_REGION_ERR_RECT_INVALID;
        }
        if (rect[0] > R_RECT_MAX || rect[1] > R_RECT_MAX || rect[2] > R_RECT_MAX ||
            rect[3] > R_RECT_MAX) {
            set_err(detail, detail_len,
                    "regions[%zu].rect [%lld,%lld,%lld,%lld] exceeds the supported maximum %lld",
                    i, rect[0], rect[1], rect[2], rect[3], R_RECT_MAX);
            return HOLO_REGION_ERR_RECT_OUT_OF_BOUNDS;
        }
        if (holo_json_get(item, "precision") == NULL) {
            set_err(detail, detail_len, "regions[%zu] missing 'precision'", i);
            return HOLO_REGION_ERR_PRECISION_REQUIRED;
        }
        e = req_str(item, "precision", precision, sizeof(precision), detail, detail_len);
        if (e != HOLO_REGION_OK) {
            return e;
        }
        if (strcmp(precision, "block") != 0) {
            rank = holo_region_precision_rank(precision);
            if (rank < 0) {
                set_err(detail, detail_len, "regions[%zu].precision '%s' unknown", i, precision);
                return HOLO_REGION_ERR_PRECISION_NOT_AVAILABLE;
            }
            set_err(detail, detail_len,
                    "regions[%zu] claims precision '%s' but v1 only has block rectangles", i,
                    precision);
            return HOLO_REGION_ERR_PRECISION_CLAIM_VIOLATION;
        }
        if (strcmp(precision, map->precision) != 0) {
            set_err(detail, detail_len, "regions[%zu].precision is finer than table precision", i);
            return HOLO_REGION_ERR_PRECISION_CLAIM_VIOLATION;
        }
        copy_cstr(row.region, sizeof(row.region), region);
        copy_cstr(row.doc, sizeof(row.doc), doc);
        row.page = page;
        row.line_start = line_start;
        row.line_end = line_end;
        row.x = rect[0];
        row.y = rect[1];
        row.w = rect[2];
        row.h = rect[3];
        copy_cstr(row.precision, sizeof(row.precision), precision);
        {
            RegionRowInternal *grown = (RegionRowInternal *)realloc(
                map->regions, (map->region_count + 1) * sizeof(RegionRowInternal));
            if (grown == NULL) {
                set_err(detail, detail_len, "out of memory");
                return HOLO_REGION_ERR_OUT_OF_MEMORY;
            }
            map->regions = grown;
        }
        map->regions[map->region_count++] = row;
    }
    if (map->region_count > 1) {
        qsort(map->regions, map->region_count, sizeof(RegionRowInternal), region_cmp);
    }
    for (i = 0; i < map->region_count; i++) {
        size_t k;
        for (k = 0; k < i; k++) {
            if (strcmp(map->regions[k].region, map->regions[i].region) == 0) {
                set_err(detail, detail_len, "duplicate region id '%s'", map->regions[i].region);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
        }
        if (i > 0 && map->regions[i - 1].line_end > map->regions[i].line_start) {
            set_err(detail, detail_len, "regions '%s' and '%s' overlap",
                    map->regions[i - 1].region, map->regions[i].region);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
    }
    return HOLO_REGION_OK;
}

/* ========================================================================= */
/* Text (pages.tsv) parsing and region/text cross-validation                 */
/* ========================================================================= */

static int all_digits(const char *s, size_t n) {
    size_t i;
    if (n == 0 || n > 9) {
        return 0;
    }
    if (s[0] == '0' && n > 1) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static long long parse_digits(const char *s, size_t n) {
    long long v = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

static HoloRegionError parse_text_rows(HoloRegionMap *map, char *detail,
                                       size_t detail_len) {
    size_t pos;
    size_t line_no = 0;
    const unsigned char *t = map->text;
    size_t len = map->text_len;
    if (len < 22) {
        set_err(detail, detail_len, "text too short for header");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    /* Require CRLF everywhere: every LF must be preceded by CR and every CR
     * followed by LF (K1 section 5.1 row layout). */
    for (pos = 0; pos < len; pos++) {
        if (t[pos] == '\n') {
            if (pos == 0 || t[pos - 1] != '\r') {
                set_err(detail, detail_len, "bare LF at byte %zu; CRLF required", pos);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
        } else if (t[pos] == '\r') {
            if (pos + 1 >= len || t[pos + 1] != '\n') {
                set_err(detail, detail_len, "bare CR at byte %zu; CRLF required", pos);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
        }
    }
    if (t[len - 2] != '\r' || t[len - 1] != '\n') {
        set_err(detail, detail_len, "text must end with CRLF");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    pos = 0;
    while (pos < len) {
        size_t nl = pos;
        while (nl < len) {
            if (t[nl] == '\r') {
                break;
            }
            nl++;
        }
        if (nl + 1 >= len || t[nl] != '\r' || t[nl + 1] != '\n') {
            set_err(detail, detail_len, "malformed line ending near byte %zu", pos);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        {
            size_t line_len = nl - pos;
            const char *line = (const char *)(t + pos);
            if (line_no == 0) {
                if (line_len != 20 || memcmp(line, "page\tdoc\tregion\ttext", 20) != 0) {
                    set_err(detail, detail_len, "pages.tsv header must be page/doc/region/text");
                    return HOLO_REGION_ERR_TABLE_CORRUPT;
                }
            } else {
                size_t tab1 = 0, tab2 = 0, tab3 = 0;
                size_t k;
                int ntabs = 0;
                TextRowInternal row;
                for (k = 0; k < line_len; k++) {
                    if (line[k] == '\t') {
                        ntabs++;
                        if (ntabs == 1) {
                            tab1 = k;
                        } else if (ntabs == 2) {
                            tab2 = k;
                        } else if (ntabs == 3) {
                            tab3 = k;
                        }
                    }
                }
                if (ntabs != 3 || tab1 == 0 || tab2 <= tab1 + 1 || tab3 <= tab2 + 1 ||
                    tab3 + 1 >= line_len) {
                    set_err(detail, detail_len, "pages.tsv data row at byte %zu is malformed",
                            pos);
                    return HOLO_REGION_ERR_TABLE_CORRUPT;
                }
                if (!all_digits(line, tab1)) {
                    set_err(detail, detail_len, "pages.tsv row page column invalid at byte %zu",
                            pos);
                    return HOLO_REGION_ERR_TABLE_CORRUPT;
                }
                memset(&row, 0, sizeof(row));
                row.page = parse_digits(line, tab1);
                if (tab2 - tab1 - 1 > 63 || tab3 - tab2 - 1 > 128) {
                    set_err(detail, detail_len, "pages.tsv row ident too long at byte %zu", pos);
                    return HOLO_REGION_ERR_TABLE_CORRUPT;
                }
                memcpy(row.doc, line + tab1 + 1, tab2 - tab1 - 1);
                row.doc[tab2 - tab1 - 1] = '\0';
                memcpy(row.region, line + tab2 + 1, tab3 - tab2 - 1);
                row.region[tab3 - tab2 - 1] = '\0';
                if (!match_ident(row.doc, 63) || !match_ident(row.region, 128)) {
                    set_err(detail, detail_len, "pages.tsv row ident invalid at byte %zu", pos);
                    return HOLO_REGION_ERR_TABLE_CORRUPT;
                }
                row.line_start = (long long)pos;
                row.text_start = (long long)(pos + tab3 + 1);
                row.text_end = (long long)(pos + line_len);
                row.line_end = (long long)(nl + 2);
                {
                    TextRowInternal *grown = (TextRowInternal *)realloc(
                        map->rows, (map->row_count + 1) * sizeof(TextRowInternal));
                    if (grown == NULL) {
                        set_err(detail, detail_len, "out of memory");
                        return HOLO_REGION_ERR_OUT_OF_MEMORY;
                    }
                    map->rows = grown;
                }
                map->rows[map->row_count++] = row;
            }
        }
        pos = nl + 2;
        line_no++;
    }
    if (map->row_count == 0) {
        set_err(detail, detail_len, "text has no data rows");
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    return HOLO_REGION_OK;
}

static HoloRegionError cross_validate(HoloRegionMap *map, char *detail,
                                      size_t detail_len) {
    size_t i;
    size_t k;
    /* Each page maps to one doc. */
    for (i = 0; i < map->row_count; i++) {
        for (k = 0; k < i; k++) {
            if (map->rows[k].page == map->rows[i].page &&
                strcmp(map->rows[k].doc, map->rows[i].doc) != 0) {
                set_err(detail, detail_len, "page %lld has rows with different docs",
                        map->rows[i].page);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
        }
    }
    /* Every declared page image must belong to a page present in the text. */
    for (i = 0; i < map->page_count; i++) {
        int seen = 0;
        for (k = 0; k < map->row_count; k++) {
            if (map->rows[k].page == map->pages[i].page) {
                seen = 1;
                if (map->pages[i].has_doc &&
                    strcmp(map->rows[k].doc, map->pages[i].doc) != 0) {
                    set_err(detail, detail_len,
                            "page_images page %lld doc '%s' disagrees with text row doc '%s'",
                            map->pages[i].page, map->pages[i].doc, map->rows[k].doc);
                    return HOLO_REGION_ERR_TABLE_CORRUPT;
                }
            }
        }
        if (!seen) {
            set_err(detail, detail_len, "page_images page %lld is not present in text",
                    map->pages[i].page);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
    }
    for (i = 0; i < map->region_count; i++) {
        RegionRowInternal *r = &map->regions[i];
        size_t first = (size_t)-1;
        size_t last = (size_t)-1;
        unsigned char *buf = NULL;
        size_t used = 0;
        size_t cap = 0;
        for (k = 0; k < map->row_count; k++) {
            if (map->rows[k].line_start == r->line_start) {
                first = k;
                break;
            }
        }
        for (k = 0; k < map->row_count; k++) {
            if (map->rows[k].line_end == r->line_end) {
                last = k;
            }
        }
        if (first == (size_t)-1 || last == (size_t)-1 || first > last) {
            set_err(detail, detail_len,
                    "region '%s' span [%lld,%lld) is not aligned to pages.tsv rows", r->region,
                    r->line_start, r->line_end);
            return HOLO_REGION_ERR_TABLE_CORRUPT;
        }
        for (k = first; k <= last; k++) {
            const TextRowInternal *tr = &map->rows[k];
            size_t tlen;
            if (tr->page != r->page || strcmp(tr->doc, r->doc) != 0 ||
                strcmp(tr->region, r->region) != 0) {
                set_err(detail, detail_len,
                        "region '%s' disagrees with pages.tsv row at byte %lld "
                        "(page/doc/region)",
                        r->region, tr->line_start);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
            if (k > first && map->rows[k - 1].line_end != tr->line_start) {
                set_err(detail, detail_len, "region '%s' spans non-contiguous rows", r->region);
                return HOLO_REGION_ERR_TABLE_CORRUPT;
            }
            tlen = (size_t)(tr->text_end - tr->text_start);
            if (used + tlen + (k > first ? 1 : 0) + 1 > cap) {
                size_t ncap = cap == 0 ? 64 : cap;
                unsigned char *nb;
                while (ncap < used + tlen + (k > first ? 1 : 0) + 1) {
                    ncap *= 2;
                }
                nb = (unsigned char *)realloc(buf, ncap);
                if (nb == NULL) {
                    free(buf);
                    set_err(detail, detail_len, "out of memory");
                    return HOLO_REGION_ERR_OUT_OF_MEMORY;
                }
                buf = nb;
                cap = ncap;
            }
            if (k > first) {
                buf[used++] = '\n';
            }
            memcpy(buf + used, map->text + tr->text_start, tlen);
            used += tlen;
        }
        if (buf == NULL) {
            buf = (unsigned char *)malloc(1);
            if (buf == NULL) {
                set_err(detail, detail_len, "out of memory");
                return HOLO_REGION_ERR_OUT_OF_MEMORY;
            }
        }
        buf[used] = '\0';
        r->text = buf;
        r->text_bytes = (long long)used;
        holo_sha256_hex(buf, used, r->text_sha256);
        r->row_first = first;
        r->row_last = last;
        r->text_col_start = map->rows[first].text_start;
        r->text_col_end = map->rows[last].text_end;
    }
    /* Region rectangles must fit the page image where a page image is declared. */
    for (i = 0; i < map->region_count; i++) {
        RegionRowInternal *r = &map->regions[i];
        for (k = 0; k < map->page_count; k++) {
            if (map->pages[k].page == r->page) {
                long long pw = map->pages[k].width;
                long long ph = map->pages[k].height;
                /* Overflow-safe: x/y/w/h are non-negative (w/h > 0) and
                 * bounded by R_RECT_MAX; pw/ph are positive. */
                if (r->x > pw || r->w > pw - r->x || r->y > ph || r->h > ph - r->y) {
                    set_err(detail, detail_len,
                            "region '%s' rect [%lld,%lld,%lld,%lld] exceeds page %lld image "
                            "%lldx%lld",
                            r->region, r->x, r->y, r->w, r->h, r->page, map->pages[k].width,
                            map->pages[k].height);
                    return HOLO_REGION_ERR_RECT_OUT_OF_BOUNDS;
                }
                if (map->pages[k].has_doc && strcmp(map->pages[k].doc, r->doc) != 0) {
                    set_err(detail, detail_len, "page %lld image doc disagrees with region '%s'",
                            r->page, r->region);
                    return HOLO_REGION_ERR_TABLE_CORRUPT;
                }
            }
        }
    }
    return HOLO_REGION_OK;
}

/* ========================================================================= */
/* Map open                                                                  */
/* ========================================================================= */

static HoloRegionError parse_table(HoloRegionMap *map, const char *json,
                                   size_t json_len, char *detail,
                                   size_t detail_len) {
    HoloJson *doc = NULL;
    const HoloJsonValue *root;
    char detail_json[160];
    HoloRegionError e = HOLO_REGION_OK;
    char fmt[64];
    char retention[32];
    char precision[24];
    char repo[80];
    char repo_kind[24];
    int has_repo_kind = 0;
    int no_char_boxes = 0;
    int rank;
    doc = holo_json_parse(json, json_len, detail_json, sizeof(detail_json));
    if (doc == NULL) {
        set_err(detail, detail_len, "region table is not valid JSON: %s", detail_json);
        return HOLO_REGION_ERR_TABLE_CORRUPT;
    }
    root = holo_json_root(doc);
    if (holo_json_type(root) != HOLO_JSON_OBJECT) {
        holo_json_free(doc);
        set_err(detail, detail_len, "region table root must be an object");
        return HOLO_REGION_ERR_REF_TYPE_INVALID;
    }
    {
        const char *bad = NULL;
        /* format first so an unknown version is reported as such. */
        const HoloJsonValue *fv = holo_json_get(root, "format");
        if (fv == NULL) {
            holo_json_free(doc);
            set_err(detail, detail_len, "missing field 'format'");
            return HOLO_REGION_ERR_REF_FORMAT_INVALID;
        }
        if (jstr(fv, fmt, sizeof(fmt)) != 0) {
            holo_json_free(doc);
            set_err(detail, detail_len, "field 'format' is not a string");
            return HOLO_REGION_ERR_REF_FORMAT_INVALID;
        }
        if (strcmp(fmt, HOLO_REGION_TABLE_FORMAT) != 0) {
            holo_json_free(doc);
            set_err(detail, detail_len, "unknown region table format '%s'", fmt);
            return HOLO_REGION_ERR_TABLE_FORMAT_UNKNOWN;
        }
        if (find_unknown_key(root, TOP_KEYS, sizeof(TOP_KEYS) / sizeof(TOP_KEYS[0]), &bad)) {
            /* `bad` points into the JSON document: copy the key before freeing
             * the document (never touch `bad` after holo_json_free). */
            char badkey[160];
            copy_cstr(badkey, sizeof(badkey), bad);
            holo_json_free(doc);
            doc = NULL;
            if (precision_claim_name(badkey)) {
                set_err(detail, detail_len,
                        "region table carries precision claim field '%s'", badkey);
                return HOLO_REGION_ERR_PRECISION_CLAIM_VIOLATION;
            }
            set_err(detail, detail_len, "unknown top-level field '%s'", badkey);
            return HOLO_REGION_ERR_REF_FIELD_UNKNOWN;
        }
    }
    e = req_str(root, "repo", repo, sizeof(repo), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }
    {
        HoloRegionError re = classify_repo_id(repo);
        if (re != HOLO_REGION_OK) {
            if (re == HOLO_REGION_ERR_REPO_ID_INVALID) {
                set_err(detail, detail_len, "repo '%s' is not a valid repo id", repo);
            } else {
                set_identity_err(detail, detail_len, "repo", repo, re);
            }
            e = re;
            goto done;
        }
    }
    copy_cstr(map->repo, sizeof(map->repo), repo);
    e = opt_str(root, "repo_kind", repo_kind, sizeof(repo_kind), &has_repo_kind, detail,
                detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }
    if (!has_repo_kind) {
        copy_cstr(repo_kind, sizeof(repo_kind), "local");
    } else if (strcmp(repo_kind, "local") != 0 && strcmp(repo_kind, "external") != 0) {
        set_err(detail, detail_len, "repo_kind '%s' is not local/external", repo_kind);
        e = HOLO_REGION_ERR_TABLE_CORRUPT;
        goto done;
    }
    copy_cstr(map->repo_kind, sizeof(map->repo_kind), repo_kind);

    e = parse_text_version(holo_json_get(root, "text_version"), map, detail, detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }
    e = parse_text_decl(holo_json_get(root, "text"), map, detail, detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }

    e = req_str(root, "image_retention", retention, sizeof(retention), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }
    if (strcmp(retention, HOLO_REGION_RETENTION_PAGE_PRESERVING) != 0 &&
        strcmp(retention, HOLO_REGION_RETENTION_TEXT_ONLY) != 0 &&
        strcmp(retention, HOLO_REGION_RETENTION_REGION_ONLY) != 0) {
        set_err(detail, detail_len,
                "image_retention '%s' unknown (page-preserving|text-only|region-only)",
                retention);
        e = HOLO_REGION_ERR_TABLE_CORRUPT;
        goto done;
    }
    copy_cstr(map->retention, sizeof(map->retention), retention);

    {
        const HoloJsonValue *pv = holo_json_get(root, "precision");
        if (pv == NULL) {
            set_err(detail, detail_len, "missing field 'precision'");
            e = HOLO_REGION_ERR_PRECISION_REQUIRED;
            goto done;
        }
        if (jstr(pv, precision, sizeof(precision)) != 0) {
            set_err(detail, detail_len, "field 'precision' is not a string");
            e = HOLO_REGION_ERR_REF_TYPE_INVALID;
            goto done;
        }
        rank = holo_region_precision_rank(precision);
        if (rank < 0) {
            set_err(detail, detail_len, "precision '%s' unknown", precision);
            e = HOLO_REGION_ERR_PRECISION_NOT_AVAILABLE;
            goto done;
        }
        if (rank > 0) {
            set_err(detail, detail_len,
                    "table claims precision '%s' but v1 carries only block rectangles",
                    precision);
            e = HOLO_REGION_ERR_PRECISION_CLAIM_VIOLATION;
            goto done;
        }
        copy_cstr(map->precision, sizeof(map->precision), precision);
    }
    e = req_bool(root, "no_character_boxes", &no_char_boxes, detail, detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }
    if (!no_char_boxes) {
        set_err(detail, detail_len,
                "no_character_boxes=false claims character boxes not present in a block table");
        e = HOLO_REGION_ERR_PRECISION_CLAIM_VIOLATION;
        goto done;
    }
    e = parse_coordinate_space(holo_json_get(root, "coordinate_space"), detail, detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }
    e = parse_regions(holo_json_get(root, "regions"), map, detail, detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }
    e = parse_page_images(holo_json_get(root, "page_images"), map, detail, detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }
    e = parse_region_images(holo_json_get(root, "region_images"), map, detail, detail_len);
    if (e != HOLO_REGION_OK) {
        goto done;
    }

done:
    holo_json_free(doc);
    return e;
}

HoloRegionError holo_region_map_open(const HoloRegionMapConfig *cfg,
                                     HoloRegionMap **out, char *error,
                                     size_t error_len) {
    HoloRegionMap *map;
    unsigned char *table_bytes = NULL;
    size_t table_len = 0;
    unsigned char *text_owned = NULL;
    int text_owned_flag = 0;
    char detail[256];
    HoloRegionError e;
    size_t i;
    if (out != NULL) {
        *out = NULL;
    }
    if (cfg == NULL || out == NULL) {
        set_err(error, error_len, "null argument");
        return HOLO_REGION_ERR_INVALID_ARGUMENT;
    }
    detail[0] = '\0';
    map = (HoloRegionMap *)calloc(1, sizeof(HoloRegionMap));
    if (map == NULL) {
        set_err(error, error_len, "out of memory");
        return HOLO_REGION_ERR_OUT_OF_MEMORY;
    }
    /* Priority contract (region_map.h): when both are set, table_json wins. */
    if (cfg->table_json != NULL) {
        if (cfg->table_len == 0) {
            set_err(error, error_len, "table_json is set but table_len is 0");
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_INVALID_ARGUMENT;
        }
        table_bytes = (unsigned char *)malloc(cfg->table_len + 1);
        if (table_bytes == NULL) {
            set_err(error, error_len, "out of memory");
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_OUT_OF_MEMORY;
        }
        memcpy(table_bytes, cfg->table_json, cfg->table_len);
        table_bytes[cfg->table_len] = '\0';
        table_len = cfg->table_len;
    } else if (cfg->table_path != NULL) {
        if (read_file_bytes(cfg->table_path, &table_bytes, &table_len, detail,
                            sizeof(detail)) != 0) {
            set_err(error, error_len, "region table: %s", detail);
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_IO;
        }
    } else {
        set_err(error, error_len, "table_json or table_path is required");
        map_free(map);
        free(map);
        return HOLO_REGION_ERR_INVALID_ARGUMENT;
    }
    if (cfg->table_sha256 != NULL) {
        char got[65];
        if (!hex64_valid(cfg->table_sha256)) {
            set_err(error, error_len, "table_sha256 is not 64 lowercase hex");
            free(table_bytes);
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_DIGEST_FORMAT_INVALID;
        }
        holo_sha256_hex(table_bytes, table_len, got);
        if (strcmp(got, cfg->table_sha256) != 0) {
            set_err(error, error_len, "region table digest mismatch (got %s)", got);
            free(table_bytes);
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_DIGEST_MISMATCH;
        }
    }
    holo_sha256_hex(table_bytes, table_len, map->table_sha256);
    e = parse_table(map, (const char *)table_bytes, table_len, detail, sizeof(detail));
    free(table_bytes);
    if (e != HOLO_REGION_OK) {
        set_err(error, error_len, "%s", detail[0] != '\0' ? detail : holo_region_error_name(e));
        map_free(map);
        free(map);
        return e;
    }
    /* Context: root, registry, repo status. */
    if (cfg->root_dir != NULL && cfg->root_dir[0] != '\0') {
        if (strlen(cfg->root_dir) >= sizeof(map->root_dir)) {
            set_err(error, error_len, "root_dir too long");
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_INVALID_ARGUMENT;
        }
        copy_cstr(map->root_dir, sizeof(map->root_dir), cfg->root_dir);
        map->has_root = 1;
    }
    if (cfg->registry != NULL) {
        if (cfg->registry_snapshot == NULL || cfg->registry_snapshot[0] == '\0') {
            set_err(error, error_len, "registry_snapshot is required with registry");
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_INVALID_ARGUMENT;
        }
        {
            HoloRegionError se = classify_snapshot_id(cfg->registry_snapshot);
            if (se != HOLO_REGION_OK) {
                if (se == HOLO_REGION_ERR_MUTABLE_CURRENT_FORBIDDEN) {
                    set_err(error, error_len, "registry_snapshot is a mutable token");
                } else if (se == HOLO_REGION_ERR_SNAPSHOT_ID_INVALID) {
                    set_err(error, error_len, "registry_snapshot is not a valid snapshot id");
                } else {
                    set_identity_err(error, error_len, "registry_snapshot",
                                     cfg->registry_snapshot, se);
                }
                map_free(map);
                free(map);
                return se;
            }
        }
        map->registry = cfg->registry;
        copy_cstr(map->registry_snapshot, sizeof(map->registry_snapshot), cfg->registry_snapshot);
    }
    if (cfg->repo_status != NULL) {
        if (strcmp(cfg->repo_status, "mounted") != 0 &&
            strcmp(cfg->repo_status, "offline") != 0 &&
            strcmp(cfg->repo_status, "unmounted") != 0) {
            set_err(error, error_len, "repo_status '%s' invalid", cfg->repo_status);
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_INVALID_ARGUMENT;
        }
        copy_cstr(map->repo_status, sizeof(map->repo_status), cfg->repo_status);
    } else if (strcmp(map->repo_kind, "external") == 0) {
        copy_cstr(map->repo_status, sizeof(map->repo_status), "offline");
    } else {
        copy_cstr(map->repo_status, sizeof(map->repo_status), "mounted");
    }
    /* Text bytes: supplied, or read from root_dir + text.path. */
    if (cfg->text_bytes != NULL) {
        text_owned = (unsigned char *)malloc(cfg->text_len + 1);
        if (text_owned == NULL) {
            set_err(error, error_len, "out of memory");
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_OUT_OF_MEMORY;
        }
        memcpy(text_owned, cfg->text_bytes, cfg->text_len);
        text_owned[cfg->text_len] = '\0';
        map->text = text_owned;
        map->text_len = cfg->text_len;
    } else {
        char path[R_MAX_PATH];
        if (!map->has_root || map->text_path[0] == '\0') {
            set_err(error, error_len,
                    "text bytes not supplied and no root_dir/text.path to read them from");
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_INVALID_ARGUMENT;
        }
        join_path(path, sizeof(path), map->root_dir, map->text_path);
        if (read_file_bytes(path, &text_owned, &map->text_len, detail, sizeof(detail)) != 0) {
            set_err(error, error_len, "text: %s", detail);
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_IO;
        }
        text_owned_flag = 1;
        map->text = text_owned;
    }
    (void)text_owned_flag;
    if ((long long)map->text_len != map->text_bytes) {
        set_err(error, error_len, "text length %zu != table text.bytes %lld", map->text_len,
                map->text_bytes);
        map_free(map);
        free(map);
        return HOLO_REGION_ERR_DIGEST_MISMATCH;
    }
    {
        char got[65];
        holo_sha256_hex(map->text, map->text_len, got);
        if (strcmp(got, map->text_sha256) != 0) {
            set_err(error, error_len,
                    "text digest mismatch: got %s, table pins %s (wrong version/corrupt text)",
                    got, map->text_sha256);
            map_free(map);
            free(map);
            return HOLO_REGION_ERR_DIGEST_MISMATCH;
        }
    }
    if (!utf8_valid(map->text, map->text_len)) {
        set_err(error, error_len, "text is not valid UTF-8");
        map_free(map);
        free(map);
        return HOLO_REGION_ERR_INVALID_UTF8;
    }
    e = parse_text_rows(map, detail, sizeof(detail));
    if (e != HOLO_REGION_OK) {
        set_err(error, error_len, "%s", detail);
        map_free(map);
        free(map);
        return e;
    }
    e = cross_validate(map, detail, sizeof(detail));
    if (e != HOLO_REGION_OK) {
        set_err(error, error_len, "%s", detail);
        map_free(map);
        free(map);
        return e;
    }
    /* Sanity: region_images bytes are validated against regions in parse. */
    (void)i;
    *out = map;
    return HOLO_REGION_OK;
}

void holo_region_map_close(HoloRegionMap *map) {
    if (map == NULL) {
        return;
    }
    map_free(map);
    free(map);
}

/* ========================================================================= */
/* Accessors                                                                 */
/* ========================================================================= */

const char *holo_region_map_repo(const HoloRegionMap *map) {
    return map != NULL ? map->repo : NULL;
}
const char *holo_region_map_unit(const HoloRegionMap *map) {
    return map != NULL ? map->unit : NULL;
}
const char *holo_region_map_generation(const HoloRegionMap *map) {
    return map != NULL ? map->generation : NULL;
}
const char *holo_region_map_snapshot(const HoloRegionMap *map) {
    return (map != NULL && map->has_snapshot) ? map->snapshot : NULL;
}
const char *holo_region_map_image_retention(const HoloRegionMap *map) {
    return map != NULL ? map->retention : NULL;
}
const char *holo_region_map_table_sha256(const HoloRegionMap *map) {
    return map != NULL ? map->table_sha256 : NULL;
}
size_t holo_region_map_region_count(const HoloRegionMap *map) {
    return map != NULL ? map->region_count : 0;
}
size_t holo_region_map_page_image_count(const HoloRegionMap *map) {
    return map != NULL ? map->page_count : 0;
}

static void fill_row(const RegionRowInternal *r, HoloRegionRow *out) {
    memset(out, 0, sizeof(*out));
    copy_cstr(out->region, sizeof(out->region), r->region);
    copy_cstr(out->doc, sizeof(out->doc), r->doc);
    out->page = r->page;
    out->line_start = r->line_start;
    out->line_end = r->line_end;
    out->rect_x = r->x;
    out->rect_y = r->y;
    out->rect_w = r->w;
    out->rect_h = r->h;
    copy_cstr(out->precision, sizeof(out->precision), r->precision);
    out->text_col_start = r->text_col_start;
    out->text_col_end = r->text_col_end;
    copy_cstr(out->text_sha256, sizeof(out->text_sha256), r->text_sha256);
    out->text_bytes = r->text_bytes;
}

HoloRegionError holo_region_map_row(const HoloRegionMap *map, size_t index,
                                    HoloRegionRow *out) {
    if (map == NULL || out == NULL) {
        return HOLO_REGION_ERR_INVALID_ARGUMENT;
    }
    if (index >= map->region_count) {
        return HOLO_REGION_ERR_REGISTRY_NOT_FOUND;
    }
    fill_row(&map->regions[index], out);
    return HOLO_REGION_OK;
}

static void format_crop_ref(char *out, size_t cap, const char *page_ref,
                            const RegionRowInternal *r) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s#rect-px:%lld,%lld,%lld,%lld", page_ref, r->x, r->y, r->w,
             r->h);
    copy_cstr(out, cap, tmp);
}

static const RegionRowInternal *find_region_row(const HoloRegionMap *map,
                                                const char *region) {
    size_t i;
    if (map == NULL || region == NULL) {
        return NULL;
    }
    for (i = 0; i < map->region_count; i++) {
        if (strcmp(map->regions[i].region, region) == 0) {
            return &map->regions[i];
        }
    }
    return NULL;
}

HoloRegionError holo_region_map_find_region(const HoloRegionMap *map,
                                            const char *region,
                                            HoloRegionRow *out) {
    const RegionRowInternal *r;
    if (map == NULL || region == NULL || out == NULL) {
        return HOLO_REGION_ERR_INVALID_ARGUMENT;
    }
    r = find_region_row(map, region);
    if (r == NULL) {
        return HOLO_REGION_ERR_REGISTRY_NOT_FOUND;
    }
    fill_row(r, out);
    return HOLO_REGION_OK;
}

/* ========================================================================= */
/* Image loading helpers                                                     */
/* ========================================================================= */

typedef struct LoadedPage {
    unsigned char *rgb;
    size_t rgb_len;
    long long width;
    long long height;
    char file_sha256[65];
    char rgb_sha256[65];
    char ref[256];
} LoadedPage;

static const PageImageInternal *find_page_image(const HoloRegionMap *map, long long page) {
    size_t i;
    for (i = 0; i < map->page_count; i++) {
        if (map->pages[i].page == page) {
            return &map->pages[i];
        }
    }
    return NULL;
}

static const RegionImageInternal *find_region_image(const HoloRegionMap *map,
                                                    const char *region) {
    size_t i;
    for (i = 0; i < map->region_image_count; i++) {
        if (strcmp(map->region_images[i].region, region) == 0) {
            return &map->region_images[i];
        }
    }
    return NULL;
}

static int is_not_present(HoloRegionError e) {
    return e == HOLO_REGION_ERR_OBJECT_NOT_FOUND ||
           e == HOLO_REGION_ERR_OBJECT_NOT_IN_VERSION ||
           e == HOLO_REGION_ERR_FACET_NOT_FOUND || e == HOLO_REGION_ERR_VERSION_NOT_FOUND ||
           e == HOLO_REGION_ERR_UNIT_UNKNOWN || e == HOLO_REGION_ERR_REPO_UNKNOWN;
}

static int is_hard_unavailable(HoloRegionError e) {
    return e == HOLO_REGION_ERR_EXTERNAL_REPO_OFFLINE ||
           e == HOLO_REGION_ERR_REPO_NOT_MOUNTED ||
           e == HOLO_REGION_ERR_VERSION_NOT_RETAINED;
}

static HoloRegionError retention_page_error(const HoloRegionMap *map) {
    if (strcmp(map->retention, HOLO_REGION_RETENTION_TEXT_ONLY) == 0) {
        return HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT;
    }
    if (strcmp(map->retention, HOLO_REGION_RETENTION_REGION_ONLY) == 0) {
        return HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED;
    }
    return HOLO_REGION_ERR_IMAGE_MISSING_PAGE_IMAGE;
}

/* Resolves a holo.object-ref.v1 reference against the map's A02 registry. */
static HoloRegionError registry_resolve(const HoloRegionMap *map, const char *object,
                                        const char *role, int with_rect,
                                        const RegionRowInternal *r,
                                        unsigned char **bytes_out, size_t *len_out,
                                        char selected_sha[65], char content_sha[65],
                                        long long *img_w, long long *img_h,
                                        char *detail, size_t detail_len) {
    char ref[1024];
    HoloObjRefResult rr;
    HoloObjRefError oe;
    char ebuf[160];
    *bytes_out = NULL;
    *len_out = 0;
    selected_sha[0] = '\0';
    content_sha[0] = '\0';
    if (img_w != NULL) {
        *img_w = 0;
    }
    if (img_h != NULL) {
        *img_h = 0;
    }
    ebuf[0] = '\0';
    if (with_rect) {
        snprintf(ref, sizeof(ref),
                 "{\"facet\":{\"role\":\"%s\"},\"format\":\"holo.object-ref.v1\","
                 "\"object\":\"%s\",\"repo\":\"%s\","
                 "\"selector\":{\"h\":%lld,\"kind\":\"rect-px\",\"precision\":\"block\","
                 "\"w\":%lld,\"x\":%lld,\"y\":%lld},"
                 "\"version\":{\"id\":\"%s\",\"kind\":\"snapshot\"}}",
                 role, object, map->repo, r->h, r->w, r->x, r->y, map->registry_snapshot);
    } else {
        snprintf(ref, sizeof(ref),
                 "{\"facet\":{\"role\":\"%s\"},\"format\":\"holo.object-ref.v1\","
                 "\"object\":\"%s\",\"repo\":\"%s\","
                 "\"version\":{\"id\":\"%s\",\"kind\":\"snapshot\"}}",
                 role, object, map->repo, map->registry_snapshot);
    }
    memset(&rr, 0, sizeof(rr));
    oe = holo_objref_resolve(map->registry, ref, &rr, ebuf, sizeof(ebuf));
    if (oe != HOLO_OBJREF_OK) {
        HoloRegionError re = holo_region_error_from_objref(oe);
        set_err(detail, detail_len, "registry resolve %s#%s: %s%s%s", object, role,
                holo_objref_error_name(oe), ebuf[0] != '\0' ? ": " : "", ebuf);
        holo_objref_result_clear(&rr);
        return re;
    }
    *bytes_out = rr.selected;
    *len_out = rr.selected_len;
    rr.selected = NULL;
    rr.selected_len = 0;
    copy_cstr(selected_sha, 65, rr.selected_sha256);
    copy_cstr(content_sha, 65, rr.content_sha256);
    if (img_w != NULL) {
        *img_w = rr.image_width;
    }
    if (img_h != NULL) {
        *img_h = rr.image_height;
    }
    holo_objref_result_clear(&rr);
    return HOLO_REGION_OK;
}

/* Fetches and verifies the whole page image.  Returns OK with loaded->rgb
 * owned by the caller; otherwise an error code (availability or rejection). */
static HoloRegionError fetch_page(const HoloRegionMap *map, const RegionRowInternal *r,
                                  LoadedPage *loaded, char *detail,
                                  size_t detail_len) {
    const PageImageInternal *rec = find_page_image(map, r->page);
    char obj[129];
    memset(loaded, 0, sizeof(*loaded));
    if (map->registry != NULL) {
        unsigned char *bytes = NULL;
        size_t blen = 0;
        char ssha[65];
        char csha[65];
        long long iw = 0, ih = 0;
        HoloRegionError e;
        if (rec != NULL) {
            copy_cstr(obj, sizeof(obj), rec->object);
        } else {
            snprintf(obj, sizeof(obj), "page-%04lld", r->page);
        }
        e = registry_resolve(map, obj, "page-image", 0, r, &bytes, &blen, ssha, csha, &iw,
                             &ih, detail, detail_len);
        if (e != HOLO_REGION_OK) {
            if (is_not_present(e)) {
                return retention_page_error(map);
            }
            return e;
        }
        {
            long long expect = 0;
            if (iw <= 0 || ih <= 0 || !rect_pixel_bytes(iw, ih, &expect) ||
                (unsigned long long)blen != (unsigned long long)expect) {
                free(bytes);
                set_err(detail, detail_len,
                        "page image bytes/dimensions disagree with the table (blen=%zu w=%lld h=%lld)",
                        blen, iw, ih);
                return HOLO_REGION_ERR_DIGEST_MISMATCH;
            }
        }
        if (rec != NULL) {
            if (iw != rec->width || ih != rec->height) {
                free(bytes);
                set_err(detail, detail_len, "page image dimensions disagree with table");
                return HOLO_REGION_ERR_DIGEST_MISMATCH;
            }
            if (strcmp(csha, rec->rgb_sha256) != 0) {
                free(bytes);
                set_err(detail, detail_len, "page image RGB digest disagrees with table");
                return HOLO_REGION_ERR_DIGEST_MISMATCH;
            }
        }
        loaded->rgb = bytes;
        loaded->rgb_len = blen;
        loaded->width = iw;
        loaded->height = ih;
        copy_cstr(loaded->rgb_sha256, sizeof(loaded->rgb_sha256), csha);
        copy_cstr(loaded->file_sha256, sizeof(loaded->file_sha256), rec != NULL ? rec->sha256 : "");
        snprintf(loaded->ref, sizeof(loaded->ref), "%s#page-image", obj);
        return HOLO_REGION_OK;
    }
    if (rec == NULL) {
        return retention_page_error(map);
    }
    {
        char path[R_MAX_PATH];
        unsigned char *raw = NULL;
        size_t raw_len = 0;
        char got[65];
        int state;
        if (!map->has_root) {
            set_err(detail, detail_len, "no root_dir configured for page images");
            return HOLO_REGION_ERR_IO;
        }
        join_path(path, sizeof(path), map->root_dir, rec->path);
        state = holo_path_state(path);
        if (state == 0) {
            return retention_page_error(map);
        }
        if (read_file_bytes(path, &raw, &raw_len, detail, detail_len) != 0) {
            return HOLO_REGION_ERR_IO;
        }
        if ((long long)raw_len != rec->bytes) {
            free(raw);
            set_err(detail, detail_len, "page %lld image %s bytes=%zu, table declares %lld",
                    rec->page, rec->path, raw_len, rec->bytes);
            return HOLO_REGION_ERR_DIGEST_MISMATCH;
        }
        holo_sha256_hex(raw, raw_len, got);
        if (strcmp(got, rec->sha256) != 0) {
            free(raw);
            set_err(detail, detail_len, "page %lld image file digest mismatch", rec->page);
            return HOLO_REGION_ERR_DIGEST_MISMATCH;
        }
        if (strcmp(rec->encoding, "png") == 0) {
            unsigned char *rgb = NULL;
            size_t rgb_len = 0;
            long long w = 0, h = 0;
            char derr[160];
            HoloRegionError de = holo_region_png_decode(raw, raw_len, &rgb, &rgb_len, &w, &h,
                                                        derr, sizeof(derr));
            free(raw);
            if (de != HOLO_REGION_OK) {
                set_err(detail, detail_len, "page %lld PNG decode: %s", rec->page, derr);
                return HOLO_REGION_ERR_IMAGE_DECODE;
            }
            if (w != rec->width || h != rec->height) {
                free(rgb);
                set_err(detail, detail_len,
                        "page %lld PNG dimensions %lldx%lld != table %lldx%lld", rec->page, w,
                        h, rec->width, rec->height);
                return HOLO_REGION_ERR_DIGEST_MISMATCH;
            }
            holo_sha256_hex(rgb, rgb_len, got);
            if (strcmp(got, rec->rgb_sha256) != 0) {
                free(rgb);
                set_err(detail, detail_len, "page %lld decoded RGB digest mismatch", rec->page);
                return HOLO_REGION_ERR_DIGEST_MISMATCH;
            }
            loaded->rgb = rgb;
            loaded->rgb_len = rgb_len;
        } else {
            /* raw-rgb888: validation at open guaranteed bytes == w*h*3 and
             * sha256 == rgb_sha256. */
            loaded->rgb = raw;
            loaded->rgb_len = raw_len;
        }
        loaded->width = rec->width;
        loaded->height = rec->height;
        copy_cstr(loaded->file_sha256, sizeof(loaded->file_sha256), rec->sha256);
        copy_cstr(loaded->rgb_sha256, sizeof(loaded->rgb_sha256), rec->rgb_sha256);
        copy_cstr(loaded->ref, sizeof(loaded->ref), rec->path);
        return HOLO_REGION_OK;
    }
}

/* Crops the region rect out of a verified page RGB buffer.  All checks are
 * overflow-safe: page_w*page_h*3 must equal page_len, the rect must fit the
 * page without wrapping, and w*h*3 must be representable and allocatable.
 * On failure sets *out=NULL, *out_len=0 and returns the error code. */
static HoloRegionError crop_rgb_from_page(const unsigned char *page_rgb, size_t page_len,
                                          long long page_w, long long page_h,
                                          const RegionRowInternal *r,
                                          unsigned char **out, size_t *out_len,
                                          char *detail, size_t detail_len) {
    unsigned long long page_need;
    size_t row_bytes;
    size_t total;
    unsigned char *crop;
    long long want = 0;
    long long j;
    *out = NULL;
    *out_len = 0;
    if (page_rgb == NULL || page_w <= 0 || page_h <= 0) {
        set_err(detail, detail_len, "page image buffer/dimensions invalid");
        return HOLO_REGION_ERR_DIGEST_MISMATCH;
    }
    page_need = (unsigned long long)page_w * 3ULL * (unsigned long long)page_h;
    if (page_need > (unsigned long long)SIZE_MAX || (size_t)page_need != page_len) {
        set_err(detail, detail_len,
                "page image length %zu disagrees with %lldx%lld RGB888", page_len, page_w,
                page_h);
        return HOLO_REGION_ERR_DIGEST_MISMATCH;
    }
    if (r->x < 0 || r->y < 0 || r->w <= 0 || r->h <= 0) {
        set_err(detail, detail_len, "region rect [%lld,%lld,%lld,%lld] invalid",
                r->x, r->y, r->w, r->h);
        return HOLO_REGION_ERR_RECT_INVALID;
    }
    if (r->x > page_w || r->w > page_w - r->x || r->y > page_h || r->h > page_h - r->y) {
        set_err(detail, detail_len,
                "region rect [%lld,%lld,%lld,%lld] exceeds page image %lldx%lld",
                r->x, r->y, r->w, r->h, page_w, page_h);
        return HOLO_REGION_ERR_RECT_OUT_OF_BOUNDS;
    }
    if (!rect_pixel_bytes(r->w, r->h, &want) || (unsigned long long)want > (unsigned long long)SIZE_MAX) {
        set_err(detail, detail_len, "region rect w*h*3 is not representable");
        return HOLO_REGION_ERR_RECT_OUT_OF_BOUNDS;
    }
    total = (size_t)want;
    row_bytes = (size_t)r->w * 3;
    crop = (unsigned char *)malloc(total);
    if (crop == NULL) {
        set_err(detail, detail_len, "out of memory for region crop");
        return HOLO_REGION_ERR_OUT_OF_MEMORY;
    }
    for (j = 0; j < r->h; j++) {
        size_t src = ((size_t)(r->y + j) * (size_t)page_w + (size_t)r->x) * 3;
        memcpy(crop + (size_t)j * row_bytes, page_rgb + src, row_bytes);
    }
    *out = crop;
    *out_len = total;
    return HOLO_REGION_OK;
}

/* Loads a retained region image (region_images record + raw RGB file).
 * Returns OK with *present=1, or OK with *present=0 when no record exists.
 * Errors are only returned for a declared-but-broken record. */
static HoloRegionError load_stored_region_file(const HoloRegionMap *map,
                                               const RegionRowInternal *r,
                                               unsigned char **crop_out,
                                               size_t *len_out, char *ref_out,
                                               size_t ref_cap, int *present,
                                               char *detail, size_t detail_len) {
    const RegionImageInternal *ri = find_region_image(map, r->region);
    char path[R_MAX_PATH];
    unsigned char *raw = NULL;
    size_t raw_len = 0;
    char got[65];
    int state;
    *present = 0;
    *crop_out = NULL;
    *len_out = 0;
    if (ref_out != NULL && ref_cap > 0) {
        ref_out[0] = '\0';
    }
    if (ri == NULL) {
        return HOLO_REGION_OK;
    }
    if (!map->has_root) {
        set_err(detail, detail_len, "no root_dir configured for region images");
        return HOLO_REGION_ERR_IO;
    }
    join_path(path, sizeof(path), map->root_dir, ri->path);
    state = holo_path_state(path);
    if (state == 0) {
        set_err(detail, detail_len, "retained region image %s is missing", ri->path);
        return HOLO_REGION_ERR_REGION_IMAGE_MISSING;
    }
    if (read_file_bytes(path, &raw, &raw_len, detail, detail_len) != 0) {
        return HOLO_REGION_ERR_IO;
    }
    {
        long long expect = 0;
        if (!rect_pixel_bytes(r->w, r->h, &expect) ||
            (unsigned long long)raw_len != (unsigned long long)expect) {
            free(raw);
            set_err(detail, detail_len, "retained region image %s has wrong byte length",
                    ri->path);
            return HOLO_REGION_ERR_REGION_IMAGE_MISMATCH;
        }
    }
    holo_sha256_hex(raw, raw_len, got);
    if (strcmp(got, ri->sha256) != 0) {
        free(raw);
        set_err(detail, detail_len, "retained region image %s digest mismatch", ri->path);
        return HOLO_REGION_ERR_REGION_IMAGE_MISMATCH;
    }
    *crop_out = raw;
    *len_out = raw_len;
    *present = 1;
    if (ref_out != NULL) {
        copy_cstr(ref_out, ref_cap, ri->path);
    }
    return HOLO_REGION_OK;
}

/* ========================================================================= */
/* Result helpers                                                            */
/* ========================================================================= */

static void set_result_error(HoloRegionResult *res, HoloRegionError code,
                             const char *reason, const char *detail,
                             char *error, size_t error_len) {
    res->outcome = holo_region_error_outcome(code);
    res->error = code;
    copy_cstr(res->error_name, sizeof(res->error_name), holo_region_error_name(code));
    if (detail != NULL) {
        copy_cstr(res->error_detail, sizeof(res->error_detail), detail);
    }
    if (reason != NULL) {
        copy_cstr(res->reason, sizeof(res->reason), reason);
    }
    if (error != NULL && error_len > 0) {
        copy_cstr(error, error_len, detail != NULL && detail[0] != '\0'
                                         ? detail
                                         : holo_region_error_name(code));
    }
}

static void image_state_fail(HoloRegionImageState *state, HoloRegionError *err,
                             char *reason, size_t reason_cap, HoloRegionError code) {
    *state = HOLO_REGION_IMAGE_UNAVAILABLE;
    *err = code;
    copy_cstr(reason, reason_cap, default_reason(code));
}

/* A rejected region-image result must not carry image bytes or crop facts.
 * Drops the crop buffer and scalar crop fields and marks the region-image
 * state unavailable with REGION_IMAGE_MISMATCH (121).  The page-image state
 * is reported independently and is left as the caller set it; only its byte
 * buffer is dropped because a rejected result never returns target bytes. */
static HoloRegionError reject_region_image(HoloRegionResult *res) {
    free(res->crop_rgb);
    res->crop_rgb = NULL;
    res->crop_rgb_len = 0;
    res->crop_bytes = 0;
    res->crop_rgb_sha256[0] = '\0';
    res->region_image_source[0] = '\0';
    res->region_image_ref[0] = '\0';
    free(res->page_rgb);
    res->page_rgb = NULL;
    res->page_rgb_len = 0;
    image_state_fail(&res->region_image_state, &res->region_image_error,
                     res->region_image_reason, sizeof(res->region_image_reason),
                     HOLO_REGION_ERR_REGION_IMAGE_MISMATCH);
    return HOLO_REGION_ERR_REGION_IMAGE_MISMATCH;
}

/* ========================================================================= */
/* Region image resolution (WANT_REGION_IMAGE)                               */
/* ========================================================================= */

static HoloRegionError want_region_image(const HoloRegionMap *map,
                                         const RegionRowInternal *r,
                                         HoloRegionResult *res, char *detail,
                                         size_t detail_len) {
    HoloRegionError page_err = HOLO_REGION_OK;
    if (map->registry != NULL) {
        /* 1. Retained region-image facet. */
        unsigned char *stored = NULL;
        size_t stored_len = 0;
        char stored_sha[65];
        char stored_csha[65];
        long long sw = 0, sh = 0;
        int have_stored = 0;
        HoloRegionError e = registry_resolve(map, r->region, "region-image", 0, r, &stored,
                                             &stored_len, stored_sha, stored_csha, &sw, &sh,
                                             detail, detail_len);
        if (e == HOLO_REGION_OK) {
            long long expect = 0;
            if (!rect_pixel_bytes(r->w, r->h, &expect) ||
                (unsigned long long)stored_len != (unsigned long long)expect) {
                free(stored);
                set_err(detail, detail_len, "region-image facet length disagrees with rect");
                /* Declared-but-broken retained image: report the region state
                 * and the page state independently (section 6.4(1)). */
                image_state_fail(&res->region_image_state, &res->region_image_error,
                                 res->region_image_reason, sizeof(res->region_image_reason),
                                 HOLO_REGION_ERR_REGION_IMAGE_MISMATCH);
                res->page_image_ref[0] = '\0';
                if (strcmp(map->retention, HOLO_REGION_RETENTION_REGION_ONLY) == 0) {
                    image_state_fail(&res->page_image_state, &res->page_image_error,
                                     res->page_image_reason, sizeof(res->page_image_reason),
                                     HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED);
                } else if (strcmp(map->retention, HOLO_REGION_RETENTION_TEXT_ONLY) == 0) {
                    image_state_fail(&res->page_image_state, &res->page_image_error,
                                     res->page_image_reason, sizeof(res->page_image_reason),
                                     HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT);
                } else {
                    /* page-preserving: report whether the page image itself
                     * is available (the broken retained crop is still the
                     * overall error). */
                    LoadedPage probe;
                    char pd[160];
                    HoloRegionError pe2 = fetch_page(map, r, &probe, pd, sizeof(pd));
                    if (pe2 == HOLO_REGION_OK) {
                        res->page_image_state = HOLO_REGION_IMAGE_AVAILABLE;
                        res->page_image_error = HOLO_REGION_OK;
                        res->page_image_reason[0] = '\0';
                        copy_cstr(res->page_image_ref, sizeof(res->page_image_ref), probe.ref);
                        copy_cstr(res->page_image_sha256, sizeof(res->page_image_sha256),
                                  probe.file_sha256);
                        copy_cstr(res->page_rgb_sha256, sizeof(res->page_rgb_sha256),
                                  probe.rgb_sha256);
                        res->page_width = probe.width;
                        res->page_height = probe.height;
                        free(probe.rgb);
                    } else {
                        image_state_fail(&res->page_image_state, &res->page_image_error,
                                         res->page_image_reason, sizeof(res->page_image_reason),
                                         pe2);
                    }
                }
                return HOLO_REGION_ERR_REGION_IMAGE_MISMATCH;
            }
            have_stored = 1;
        } else if (is_not_present(e)) {
            have_stored = 0;
        } else if (e == HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT ||
                   e == HOLO_REGION_ERR_IMAGE_MISSING_PAGE_IMAGE ||
                   e == HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED ||
                   e == HOLO_REGION_ERR_REGION_IMAGE_MISSING) {
            have_stored = 0;
        } else {
            return e;
        }
        /* 2. Page availability / crop through A02 rect-px. */
        if (strcmp(map->retention, HOLO_REGION_RETENTION_REGION_ONLY) == 0) {
            /* Region-only: page images are deliberately not retained; do not
             * attempt a page resolve, just report the state. */
            image_state_fail(&res->page_image_state, &res->page_image_error,
                             res->page_image_reason, sizeof(res->page_image_reason),
                             HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED);
            res->page_image_ref[0] = '\0';
            if (!have_stored) {
                set_err(detail, detail_len, "no retained region image for '%s'", r->region);
                image_state_fail(&res->region_image_state, &res->region_image_error,
                                 res->region_image_reason, sizeof(res->region_image_reason),
                                 HOLO_REGION_ERR_REGION_IMAGE_MISSING);
                return HOLO_REGION_ERR_REGION_IMAGE_MISSING;
            }
            {
                /* region_images[] is an optional pin even when the bytes come
                 * from the registry: the retained facet must match it. */
                const RegionImageInternal *ri = find_region_image(map, r->region);
                if (ri != NULL && strcmp(ri->sha256, stored_sha) != 0) {
                    free(stored);
                    set_err(detail, detail_len,
                            "region image digest disagrees with table region_images pin");
                    return reject_region_image(res);
                }
            }
            res->region_image_state = HOLO_REGION_IMAGE_AVAILABLE;
            res->region_image_error = HOLO_REGION_OK;
            res->region_image_reason[0] = '\0';
            res->crop_rgb = stored;
            res->crop_rgb_len = stored_len;
            copy_cstr(res->crop_rgb_sha256, sizeof(res->crop_rgb_sha256), stored_sha);
            res->crop_bytes = (long long)stored_len;
            copy_cstr(res->region_image_source, sizeof(res->region_image_source),
                      "registry-region-image");
            snprintf(res->region_image_ref, sizeof(res->region_image_ref), "%s#region-image",
                     r->region);
            return HOLO_REGION_OK;
        }
        {
            unsigned char *crop = NULL;
            size_t crop_len = 0;
            char crop_sha[65];
            char page_csha[65];
            long long pw = 0, ph = 0;
            HoloRegionError pe;
            char pdetail[200];
            const PageImageInternal *rec = find_page_image(map, r->page);
            char obj[129];
            pdetail[0] = '\0';
            if (rec != NULL) {
                copy_cstr(obj, sizeof(obj), rec->object);
            } else {
                snprintf(obj, sizeof(obj), "page-%04lld", r->page);
            }
            pe = registry_resolve(map, obj, "page-image", 1, r, &crop, &crop_len, crop_sha,
                                  page_csha, &pw, &ph, pdetail, sizeof(pdetail));
            if (pe == HOLO_REGION_OK) {
                /* Page image is available: fill page state and verify. */
                res->page_image_state = HOLO_REGION_IMAGE_AVAILABLE;
                res->page_image_error = HOLO_REGION_OK;
                res->page_image_reason[0] = '\0';
                snprintf(res->page_image_ref, sizeof(res->page_image_ref), "%s#page-image", obj);
                res->page_width = rec != NULL ? rec->width : pw;
                res->page_height = rec != NULL ? rec->height : ph;
                if (rec != NULL) {
                    copy_cstr(res->page_image_sha256, sizeof(res->page_image_sha256),
                              rec->sha256);
                    copy_cstr(res->page_rgb_sha256, sizeof(res->page_rgb_sha256),
                              rec->rgb_sha256);
                } else {
                    copy_cstr(res->page_rgb_sha256, sizeof(res->page_rgb_sha256), page_csha);
                }
                if (have_stored) {
                    if (strcmp(crop_sha, stored_sha) != 0) {
                        free(crop);
                        free(stored);
                        set_err(detail, detail_len,
                                "retained region image disagrees with page crop for '%s'",
                                r->region);
                        return reject_region_image(res);
                    }
                    free(crop);
                    res->crop_rgb = stored;
                    res->crop_rgb_len = stored_len;
                    copy_cstr(res->crop_rgb_sha256, sizeof(res->crop_rgb_sha256), stored_sha);
                    res->crop_bytes = (long long)stored_len;
                    copy_cstr(res->region_image_source, sizeof(res->region_image_source),
                              "registry-region-image");
                    snprintf(res->region_image_ref, sizeof(res->region_image_ref),
                             "%s#region-image", r->region);
                } else {
                    res->crop_rgb = crop;
                    res->crop_rgb_len = crop_len;
                    copy_cstr(res->crop_rgb_sha256, sizeof(res->crop_rgb_sha256), crop_sha);
                    res->crop_bytes = (long long)crop_len;
                    copy_cstr(res->region_image_source, sizeof(res->region_image_source),
                              "registry-page-crop");
                    {
                        char tmp[512];
                        snprintf(tmp, sizeof(tmp), "%s#page-image#rect-px:%lld,%lld,%lld,%lld",
                                 obj, r->x, r->y, r->w, r->h);
                        copy_cstr(res->region_image_ref, sizeof(res->region_image_ref), tmp);
                    }
                }
                res->region_image_state = HOLO_REGION_IMAGE_AVAILABLE;
                res->region_image_error = HOLO_REGION_OK;
                res->region_image_reason[0] = '\0';
                /* Verify a table digest pin on the crop, if declared. */
                {
                    const RegionImageInternal *ri = find_region_image(map, r->region);
                    if (ri != NULL && strcmp(ri->sha256, res->crop_rgb_sha256) != 0) {
                        set_err(detail, detail_len,
                                "region image digest disagrees with table region_images pin");
                        return reject_region_image(res);
                    }
                }
                return HOLO_REGION_OK;
            }
            /* Page crop unavailable. */
            if (is_not_present(pe)) {
                page_err = retention_page_error(map);
            } else if (pe == HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT ||
                       pe == HOLO_REGION_ERR_IMAGE_MISSING_PAGE_IMAGE) {
                page_err = pe;
            } else {
                page_err = pe;
            }
            if (have_stored) {
                /* Retained crop satisfies the request; page stays unavailable. */
                image_state_fail(&res->page_image_state, &res->page_image_error,
                                 res->page_image_reason, sizeof(res->page_image_reason),
                                 page_err);
                res->page_image_ref[0] = '\0';
                res->region_image_state = HOLO_REGION_IMAGE_AVAILABLE;
                res->region_image_error = HOLO_REGION_OK;
                res->region_image_reason[0] = '\0';
                res->crop_rgb = stored;
                res->crop_rgb_len = stored_len;
                copy_cstr(res->crop_rgb_sha256, sizeof(res->crop_rgb_sha256), stored_sha);
                res->crop_bytes = (long long)stored_len;
                copy_cstr(res->region_image_source, sizeof(res->region_image_source),
                          "registry-region-image");
                snprintf(res->region_image_ref, sizeof(res->region_image_ref), "%s#region-image",
                         r->region);
                {
                    const RegionImageInternal *ri = find_region_image(map, r->region);
                    if (ri != NULL && strcmp(ri->sha256, stored_sha) != 0) {
                        set_err(detail, detail_len,
                                "region image digest disagrees with table region_images pin");
                        return reject_region_image(res);
                    }
                }
                return HOLO_REGION_OK;
            }
            /* No stored crop: the requested region image is unavailable. */
            {
                HoloRegionError overall;
                if (is_hard_unavailable(page_err) || page_err == HOLO_REGION_ERR_IMAGE_DECODE ||
                    page_err == HOLO_REGION_ERR_DIGEST_MISMATCH ||
                    page_err == HOLO_REGION_ERR_IO) {
                    overall = page_err;
                } else if (strcmp(map->retention, HOLO_REGION_RETENTION_REGION_ONLY) == 0) {
                    overall = HOLO_REGION_ERR_REGION_IMAGE_MISSING;
                } else {
                    overall = page_err;
                }
                image_state_fail(&res->page_image_state, &res->page_image_error,
                                 res->page_image_reason, sizeof(res->page_image_reason),
                                 page_err);
                set_err(detail, detail_len, "%s", pdetail[0] != '\0' ? pdetail
                                                                     : holo_region_error_name(overall));
                image_state_fail(&res->region_image_state, &res->region_image_error,
                                 res->region_image_reason, sizeof(res->region_image_reason),
                                 overall);
                res->page_image_ref[0] = '\0';
                return overall;
            }
        }
    }
    /* ---- filesystem mode ---- */
    {
        unsigned char *stored = NULL;
        size_t stored_len = 0;
        char stored_ref[256];
        int have_stored = 0;
        int present = 0;
        HoloRegionError se = load_stored_region_file(map, r, &stored, &stored_len, stored_ref,
                                                     sizeof(stored_ref), &present, detail,
                                                     detail_len);
        if (se != HOLO_REGION_OK) {
            /* The declared retained region image is declared-but-unusable
             * (missing -> 120, IO -> 112, length/digest mismatch -> 121).
             * Report the region-image state and the page-image state
             * independently instead of leaving both at not_requested. */
            image_state_fail(&res->region_image_state, &res->region_image_error,
                             res->region_image_reason, sizeof(res->region_image_reason), se);
            res->page_image_ref[0] = '\0';
            if (strcmp(map->retention, HOLO_REGION_RETENTION_REGION_ONLY) == 0) {
                image_state_fail(&res->page_image_state, &res->page_image_error,
                                 res->page_image_reason, sizeof(res->page_image_reason),
                                 HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED);
            } else if (strcmp(map->retention, HOLO_REGION_RETENTION_TEXT_ONLY) == 0) {
                image_state_fail(&res->page_image_state, &res->page_image_error,
                                 res->page_image_reason, sizeof(res->page_image_reason),
                                 HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT);
            } else {
                /* page-preserving: report whether the page image itself is
                 * available; the retained-crop failure is still the overall
                 * error (e.g. 120 REGION_IMAGE_MISSING). */
                LoadedPage probe;
                char pd[160];
                HoloRegionError pe2 = fetch_page(map, r, &probe, pd, sizeof(pd));
                if (pe2 == HOLO_REGION_OK) {
                    res->page_image_state = HOLO_REGION_IMAGE_AVAILABLE;
                    res->page_image_error = HOLO_REGION_OK;
                    res->page_image_reason[0] = '\0';
                    copy_cstr(res->page_image_ref, sizeof(res->page_image_ref), probe.ref);
                    copy_cstr(res->page_image_sha256, sizeof(res->page_image_sha256),
                              probe.file_sha256);
                    copy_cstr(res->page_rgb_sha256, sizeof(res->page_rgb_sha256),
                              probe.rgb_sha256);
                    res->page_width = probe.width;
                    res->page_height = probe.height;
                    free(probe.rgb);
                } else {
                    image_state_fail(&res->page_image_state, &res->page_image_error,
                                     res->page_image_reason, sizeof(res->page_image_reason),
                                     pe2);
                }
            }
            return se;
        }
        have_stored = present;
        {
            LoadedPage lp;
            unsigned char *crop = NULL;
            size_t crop_len = 0;
            HoloRegionError pe = fetch_page(map, r, &lp, detail, detail_len);
            if (pe == HOLO_REGION_OK) {
                char crop_sha[65];
                {
                    HoloRegionError ce = crop_rgb_from_page(
                        lp.rgb, lp.rgb_len, lp.width, lp.height, r, &crop, &crop_len,
                        detail, detail_len);
                    if (ce != HOLO_REGION_OK) {
                        free(lp.rgb);
                        free(stored);
                        return ce;
                    }
                }
                holo_sha256_hex(crop, crop_len, crop_sha);
                /* Fill page state. */
                res->page_image_state = HOLO_REGION_IMAGE_AVAILABLE;
                res->page_image_error = HOLO_REGION_OK;
                res->page_image_reason[0] = '\0';
                copy_cstr(res->page_image_ref, sizeof(res->page_image_ref), lp.ref);
                copy_cstr(res->page_image_sha256, sizeof(res->page_image_sha256),
                          lp.file_sha256);
                copy_cstr(res->page_rgb_sha256, sizeof(res->page_rgb_sha256),
                          lp.rgb_sha256);
                res->page_width = lp.width;
                res->page_height = lp.height;
                if (have_stored) {
                    char stored_sha[65];
                    holo_sha256_hex(stored, stored_len, stored_sha);
                    if (stored_len != crop_len || strcmp(stored_sha, crop_sha) != 0) {
                        free(crop);
                        free(stored);
                        free(lp.rgb);
                        set_err(detail, detail_len,
                                "retained region image disagrees with page crop for '%s'",
                                r->region);
                        return HOLO_REGION_ERR_REGION_IMAGE_MISMATCH;
                    }
                    free(crop);
                    free(lp.rgb);
                    res->crop_rgb = stored;
                    res->crop_rgb_len = stored_len;
                    copy_cstr(res->crop_rgb_sha256, sizeof(res->crop_rgb_sha256), crop_sha);
                    res->crop_bytes = (long long)stored_len;
                    copy_cstr(res->region_image_source, sizeof(res->region_image_source),
                              "stored-region-image");
                    copy_cstr(res->region_image_ref, sizeof(res->region_image_ref), stored_ref);
                } else {
                    free(lp.rgb);
                    res->crop_rgb = crop;
                    res->crop_rgb_len = crop_len;
                    copy_cstr(res->crop_rgb_sha256, sizeof(res->crop_rgb_sha256), crop_sha);
                    res->crop_bytes = (long long)crop_len;
                    copy_cstr(res->region_image_source, sizeof(res->region_image_source),
                              "page-crop");
                    format_crop_ref(res->region_image_ref, sizeof(res->region_image_ref), lp.ref,
                                    r);
                }
                res->region_image_state = HOLO_REGION_IMAGE_AVAILABLE;
                res->region_image_error = HOLO_REGION_OK;
                res->region_image_reason[0] = '\0';
                {
                    const RegionImageInternal *ri = find_region_image(map, r->region);
                    if (ri != NULL && strcmp(ri->sha256, res->crop_rgb_sha256) != 0) {
                        set_err(detail, detail_len,
                                "region image digest disagrees with table region_images pin");
                        return reject_region_image(res);
                    }
                }
                return HOLO_REGION_OK;
            }
            /* Page image failed. */
            page_err = pe;
            if (have_stored) {
                image_state_fail(&res->page_image_state, &res->page_image_error,
                                 res->page_image_reason, sizeof(res->page_image_reason),
                                 page_err);
                res->page_image_ref[0] = '\0';
                res->region_image_state = HOLO_REGION_IMAGE_AVAILABLE;
                res->region_image_error = HOLO_REGION_OK;
                res->region_image_reason[0] = '\0';
                res->crop_rgb = stored;
                res->crop_rgb_len = stored_len;
                {
                    char stored_sha[65];
                    holo_sha256_hex(stored, stored_len, stored_sha);
                    copy_cstr(res->crop_rgb_sha256, sizeof(res->crop_rgb_sha256), stored_sha);
                }
                res->crop_bytes = (long long)stored_len;
                copy_cstr(res->region_image_source, sizeof(res->region_image_source),
                          "stored-region-image");
                copy_cstr(res->region_image_ref, sizeof(res->region_image_ref), stored_ref);
                {
                    const RegionImageInternal *ri = find_region_image(map, r->region);
                    if (ri != NULL && strcmp(ri->sha256, res->crop_rgb_sha256) != 0) {
                        set_err(detail, detail_len,
                                "region image digest disagrees with table region_images pin");
                        return reject_region_image(res);
                    }
                }
                return HOLO_REGION_OK;
            }
            {
                HoloRegionError overall;
                if (is_hard_unavailable(page_err) || page_err == HOLO_REGION_ERR_IMAGE_DECODE ||
                    page_err == HOLO_REGION_ERR_DIGEST_MISMATCH ||
                    page_err == HOLO_REGION_ERR_IO) {
                    overall = page_err;
                } else if (strcmp(map->retention, HOLO_REGION_RETENTION_REGION_ONLY) == 0) {
                    overall = HOLO_REGION_ERR_REGION_IMAGE_MISSING;
                } else {
                    overall = page_err;
                }
                image_state_fail(&res->page_image_state, &res->page_image_error,
                                 res->page_image_reason, sizeof(res->page_image_reason),
                                 page_err);
                image_state_fail(&res->region_image_state, &res->region_image_error,
                                 res->region_image_reason, sizeof(res->region_image_reason),
                                 overall);
                res->page_image_ref[0] = '\0';
                return overall;
            }
        }
    }
}

/* ========================================================================= */
/* Page image resolution (WANT_PAGE_IMAGE)                                   */
/* ========================================================================= */

static HoloRegionError want_page_image(const HoloRegionMap *map,
                                       const RegionRowInternal *r, HoloRegionResult *res,
                                       char *detail, size_t detail_len) {
    LoadedPage lp;
    HoloRegionError pe = fetch_page(map, r, &lp, detail, detail_len);
    unsigned char *crop;
    size_t crop_len;
    char crop_sha[65];
    if (pe != HOLO_REGION_OK) {
        image_state_fail(&res->page_image_state, &res->page_image_error,
                         res->page_image_reason, sizeof(res->page_image_reason), pe);
        image_state_fail(&res->region_image_state, &res->region_image_error,
                         res->region_image_reason, sizeof(res->region_image_reason), pe);
        res->page_image_ref[0] = '\0';
        return pe;
    }
    res->page_image_state = HOLO_REGION_IMAGE_AVAILABLE;
    res->page_image_error = HOLO_REGION_OK;
    res->page_image_reason[0] = '\0';
    copy_cstr(res->page_image_ref, sizeof(res->page_image_ref), lp.ref);
    copy_cstr(res->page_image_sha256, sizeof(res->page_image_sha256), lp.file_sha256);
    copy_cstr(res->page_rgb_sha256, sizeof(res->page_rgb_sha256), lp.rgb_sha256);
    res->page_width = lp.width;
    res->page_height = lp.height;
    res->page_rgb = lp.rgb;
    res->page_rgb_len = lp.rgb_len;
    {
        HoloRegionError ce = crop_rgb_from_page(lp.rgb, lp.rgb_len, lp.width, lp.height, r,
                                                &crop, &crop_len, detail, detail_len);
        if (ce != HOLO_REGION_OK) {
            return ce;
        }
    }
    holo_sha256_hex(crop, crop_len, crop_sha);
    res->crop_rgb = crop;
    res->crop_rgb_len = crop_len;
    copy_cstr(res->crop_rgb_sha256, sizeof(res->crop_rgb_sha256), crop_sha);
    res->crop_bytes = (long long)crop_len;
    res->region_image_state = HOLO_REGION_IMAGE_AVAILABLE;
    res->region_image_error = HOLO_REGION_OK;
    res->region_image_reason[0] = '\0';
    copy_cstr(res->region_image_source, sizeof(res->region_image_source), "page-crop");
    format_crop_ref(res->region_image_ref, sizeof(res->region_image_ref), lp.ref, r);
    {
        const RegionImageInternal *ri = find_region_image(map, r->region);
        if (ri != NULL && strcmp(ri->sha256, crop_sha) != 0) {
            set_err(detail, detail_len,
                    "region image digest disagrees with table region_images pin");
            return reject_region_image(res);
        }
    }
    return HOLO_REGION_OK;
}

/* ========================================================================= */
/* Locate                                                                    */
/* ========================================================================= */

static HoloRegionError fail_locate(HoloRegionResult *res, HoloRegionError code,
                                   const char *reason, const char *detail,
                                   char *error, size_t error_len) {
    set_result_error(res, code, reason != NULL ? reason : default_reason(code), detail, error,
                     error_len);
    return code;
}

HoloRegionError holo_region_locate(const HoloRegionMap *map,
                                   const HoloRegionQuery *query,
                                   HoloRegionResult *res, char *error,
                                   size_t error_len) {
    char detail[256];
    char row_detail[160];
    const TextRowInternal *hit = NULL;
    const RegionRowInternal *region = NULL;
    size_t i;
    int request_rank;
    const char *requested_precision;
    detail[0] = '\0';
    if (map == NULL || query == NULL || res == NULL) {
        set_err(error, error_len, "null argument");
        return HOLO_REGION_ERR_INVALID_ARGUMENT;
    }
    memset(res, 0, sizeof(*res));
    copy_cstr(res->repo, sizeof(res->repo), map->repo);
    copy_cstr(res->unit, sizeof(res->unit), map->unit);
    copy_cstr(res->generation, sizeof(res->generation), map->generation);
    if (map->has_snapshot) {
        copy_cstr(res->snapshot, sizeof(res->snapshot), map->snapshot);
    }
    snprintf(res->content_version, sizeof(res->content_version), "%s@%s", map->unit,
             map->generation);
    copy_cstr(res->text_sha256, sizeof(res->text_sha256), map->text_sha256);
    copy_cstr(res->coordinate_space, sizeof(res->coordinate_space), "page-image");
    copy_cstr(res->precision, sizeof(res->precision), map->precision);

    if (query->unit == NULL || query->unit[0] == '\0' || query->generation == NULL ||
        query->generation[0] == '\0') {
        return fail_locate(res, HOLO_REGION_ERR_INVALID_ARGUMENT, "invalid_argument",
                           "unit and generation are required", error, error_len);
    }
    if (!match_lower_ident(query->unit, 64)) {
        return fail_locate(res, HOLO_REGION_ERR_UNIT_UNKNOWN, "unit_unknown",
                           "query unit is not a valid unit id", error, error_len);
    }
    if (is_mutable_token(query->generation)) {
        return fail_locate(res, HOLO_REGION_ERR_MUTABLE_CURRENT_FORBIDDEN,
                           "mutable_current_forbidden", "generation is a mutable token", error,
                           error_len);
    }
    if (!match_generation(query->generation)) {
        return fail_locate(res, HOLO_REGION_ERR_GENERATION_ID_INVALID,
                           "generation_id_invalid", "generation is not gen-NNNN", error,
                           error_len);
    }
    if (query->snapshot != NULL) {
        HoloRegionError se = classify_snapshot_id(query->snapshot);
        if (se != HOLO_REGION_OK) {
            const char *why = "snapshot id is not an identity";
            if (se == HOLO_REGION_ERR_MUTABLE_CURRENT_FORBIDDEN) {
                why = "snapshot is a mutable token";
            } else if (se == HOLO_REGION_ERR_SNAPSHOT_ID_INVALID) {
                why = "snapshot id invalid";
            } else if (se == HOLO_REGION_ERR_CURSOR_NOT_IDENTITY) {
                why = "snapshot is a call cursor, not an identity";
            } else if (se == HOLO_REGION_ERR_PATH_NOT_IDENTITY ||
                       se == HOLO_REGION_ERR_URL_NOT_IDENTITY) {
                why = "snapshot is a path/URL, not an identity";
            }
            return fail_locate(res, se, NULL, why, error, error_len);
        }
    }
    requested_precision = query->precision != NULL ? query->precision : "block";
    request_rank = holo_region_precision_rank(requested_precision);
    copy_cstr(res->requested_precision, sizeof(res->requested_precision), requested_precision);
    if (request_rank < 0) {
        return fail_locate(res, HOLO_REGION_ERR_PRECISION_NOT_AVAILABLE,
                           "precision_not_available", "requested precision is unknown", error,
                           error_len);
    }
    if (request_rank > holo_region_precision_rank(map->precision)) {
        return fail_locate(res, HOLO_REGION_ERR_PRECISION_NOT_AVAILABLE,
                           "precision_not_available",
                           "requested precision is finer than available block precision", error,
                           error_len);
    }
    /* Repo availability context (K1 section 3.2 step 2). */
    if (strcmp(map->repo_status, "offline") == 0) {
        if (strcmp(map->repo_kind, "external") == 0) {
            return fail_locate(res, HOLO_REGION_ERR_EXTERNAL_REPO_OFFLINE,
                               "external_repo_offline", "external repo is offline", error,
                               error_len);
        }
        return fail_locate(res, HOLO_REGION_ERR_REPO_NOT_MOUNTED, "repo_not_mounted",
                           "local repo is not mounted", error, error_len);
    }
    if (strcmp(map->repo_status, "unmounted") == 0) {
        return fail_locate(res, HOLO_REGION_ERR_REPO_NOT_MOUNTED, "repo_not_mounted",
                           "repo is not mounted", error, error_len);
    }
    /* Version pin (K1 generation/snapshot pin semantics). */
    if (strcmp(query->unit, map->unit) != 0 ||
        strcmp(query->generation, map->generation) != 0) {
        return fail_locate(res, HOLO_REGION_ERR_VERSION_NOT_FOUND, "version_not_found",
                           "requested text version is not the table's unit@generation", error,
                           error_len);
    }
    if (map->has_snapshot) {
        if (query->snapshot == NULL || strcmp(query->snapshot, map->snapshot) != 0) {
            return fail_locate(res, HOLO_REGION_ERR_VERSION_NOT_FOUND, "version_not_found",
                               "table is pinned to a different snapshot", error, error_len);
        }
    } else if (query->snapshot != NULL) {
        return fail_locate(res, HOLO_REGION_ERR_VERSION_NOT_FOUND, "version_not_found",
                           "query names a snapshot but the table version is generation-only",
                           error, error_len);
    }
    if (query->text_sha256 != NULL) {
        if (!hex64_valid(query->text_sha256)) {
            return fail_locate(res, HOLO_REGION_ERR_DIGEST_FORMAT_INVALID,
                               "digest_format_invalid", "text_sha256 is not 64 lowercase hex",
                               error, error_len);
        }
        if (strcmp(query->text_sha256, map->text_sha256) != 0) {
            return fail_locate(res, HOLO_REGION_ERR_DIGEST_MISMATCH, "digest_mismatch",
                               "query text_sha256 pin differs from the table text", error,
                               error_len);
        }
    }
    /* Hit offsets. */
    if (query->page <= 0 || query->line_offset < 0 || query->match_offset < 0 ||
        query->match_len <= 0 || query->line_offset > query->match_offset) {
        return fail_locate(res, HOLO_REGION_ERR_BYTE_RANGE_INVALID, "byte_range_invalid",
                           "hit offsets/range invalid (need 0 <= line <= match, len >= 1, page > 0)",
                           error, error_len);
    }
    if (query->match_offset > (long long)map->text_len ||
        query->match_len > (long long)map->text_len - query->match_offset) {
        return fail_locate(res, HOLO_REGION_ERR_BYTE_RANGE_OUT_OF_BOUNDS,
                           "byte_range_out_of_bounds",
                           "match range exceeds the logical text length", error, error_len);
    }
    {
        int page_seen = 0;
        for (i = 0; i < map->row_count; i++) {
            if (map->rows[i].page == query->page) {
                page_seen = 1;
                break;
            }
        }
        if (!page_seen) {
            return fail_locate(res, HOLO_REGION_ERR_PAGE_UNKNOWN, "page_unknown",
                               "page is not present in the text/region table", error, error_len);
        }
    }
    /* Find the hit row: line_offset must be a data-row head (K1 section 5.2). */
    for (i = 0; i < map->row_count; i++) {
        if (map->rows[i].line_start == query->line_offset) {
            hit = &map->rows[i];
            break;
        }
    }
    if (hit == NULL) {
        return fail_locate(res, HOLO_REGION_ERR_HIT_MISMATCH, "offset_mismatch",
                           "line_offset is not the head of a pages.tsv data row", error,
                           error_len);
    }
    res->has_hit = 1;
    res->page = query->page;
    res->line_offset = query->line_offset;
    res->match_offset = query->match_offset;
    res->match_len = query->match_len;
    res->row_start = hit->line_start;
    res->row_end = hit->line_end;
    res->text_start = hit->text_start;
    res->text_end = hit->text_end;
    copy_cstr(res->doc, sizeof(res->doc), hit->doc);
    if (hit->page != query->page) {
        return fail_locate(res, HOLO_REGION_ERR_HIT_MISMATCH, "page_mismatch",
                           "hit row belongs to a different page", error, error_len);
    }
    if (query->match_offset < hit->text_start ||
        query->match_offset + query->match_len > hit->text_end) {
        return fail_locate(res, HOLO_REGION_ERR_HIT_MISMATCH, "offset_mismatch",
                           "match range does not lie within the hit row text column", error,
                           error_len);
    }
    if (!is_char_boundary(map->text, map->text_len, (size_t)query->match_offset) ||
        !is_char_boundary(map->text, map->text_len,
                          (size_t)(query->match_offset + query->match_len))) {
        return fail_locate(res, HOLO_REGION_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY,
                           "byte_range_not_on_char_boundary",
                           "match start/end is not on a UTF-8 code point boundary", error,
                           error_len);
    }
    if (query->needle != NULL) {
        size_t nlen = strlen(query->needle);
        if (!utf8_valid((const unsigned char *)query->needle, nlen)) {
            return fail_locate(res, HOLO_REGION_ERR_INVALID_UTF8, "invalid_utf8",
                               "needle is not valid UTF-8", error, error_len);
        }
        if ((long long)nlen != query->match_len ||
            memcmp(map->text + query->match_offset, query->needle, nlen) != 0) {
            return fail_locate(res, HOLO_REGION_ERR_HIT_MISMATCH, "search_mismatch",
                               "needle does not equal the bytes at match_offset", error,
                               error_len);
        }
    }
    /* Unique region containing the hit: line_start <= line_offset,
     * line_start <= match_offset, match_offset+match_len <= line_end. */
    {
        int count = 0;
        for (i = 0; i < map->region_count; i++) {
            const RegionRowInternal *r = &map->regions[i];
            if (r->line_start <= query->line_offset && r->line_start <= query->match_offset &&
                query->match_offset + query->match_len <= r->line_end) {
                region = r;
                count++;
            }
        }
        if (count == 0) {
            return fail_locate(res, HOLO_REGION_ERR_UNKNOWN_REGION, "unknown_region",
                               "no region in the table contains this hit", error, error_len);
        }
        if (count > 1) {
            return fail_locate(res, HOLO_REGION_ERR_UNKNOWN_REGION, "ambiguous_region",
                               "more than one region contains this hit", error, error_len);
        }
    }
    if (region->page != hit->page || strcmp(region->doc, hit->doc) != 0 ||
        strcmp(region->region, hit->region) != 0) {
        return fail_locate(res, HOLO_REGION_ERR_TABLE_CORRUPT, "table_text_inconsistent",
                           "region table disagrees with the text row's page/doc/region columns",
                           error, error_len);
    }
    if (query->region != NULL && strcmp(query->region, region->region) != 0) {
        return fail_locate(res, HOLO_REGION_ERR_REGION_MISMATCH, "region_mismatch",
                           "expected region id differs from the mapped region", error,
                           error_len);
    }
    res->has_region = 1;
    copy_cstr(res->region, sizeof(res->region), region->region);
    res->line_start = region->line_start;
    res->line_end = region->line_end;
    res->text_col_start = region->text_col_start;
    res->text_col_end = region->text_col_end;
    res->rect_x = region->x;
    res->rect_y = region->y;
    res->rect_w = region->w;
    res->rect_h = region->h;
    copy_cstr(res->precision, sizeof(res->precision), region->precision);
    copy_cstr(res->region_text_sha256, sizeof(res->region_text_sha256), region->text_sha256);
    res->region_text_bytes = region->text_bytes;
    if (query->want == HOLO_REGION_WANT_MAPPING) {
        res->outcome = HOLO_OBJREF_OUTCOME_OK;
        res->error = HOLO_REGION_OK;
        copy_cstr(res->error_name, sizeof(res->error_name), "OK");
        return HOLO_REGION_OK;
    }
    if (query->want == HOLO_REGION_WANT_PAGE_IMAGE) {
        HoloRegionError e = want_page_image(map, region, res, row_detail, sizeof(row_detail));
        if (e != HOLO_REGION_OK) {
            char *out = detail;
            size_t out_cap = sizeof(detail);
            (void)out_cap;
            set_err(out, sizeof(detail), "%s", row_detail[0] != '\0' ? row_detail
                                                                     : holo_region_error_name(e));
            set_result_error(res, e, default_reason(e), out, error, error_len);
            return e;
        }
        res->outcome = HOLO_OBJREF_OUTCOME_OK;
        res->error = HOLO_REGION_OK;
        copy_cstr(res->error_name, sizeof(res->error_name), "OK");
        return HOLO_REGION_OK;
    }
    if (query->want == HOLO_REGION_WANT_REGION_IMAGE) {
        HoloRegionError e = want_region_image(map, region, res, row_detail, sizeof(row_detail));
        if (e != HOLO_REGION_OK) {
            set_err(detail, sizeof(detail), "%s", row_detail[0] != '\0' ? row_detail
                                                                        : holo_region_error_name(e));
            set_result_error(res, e, default_reason(e), detail, error, error_len);
            return e;
        }
        res->outcome = HOLO_OBJREF_OUTCOME_OK;
        res->error = HOLO_REGION_OK;
        copy_cstr(res->error_name, sizeof(res->error_name), "OK");
        return HOLO_REGION_OK;
    }
    return fail_locate(res, HOLO_REGION_ERR_INVALID_ARGUMENT, "invalid_argument",
                       "unknown want mode", error, error_len);
}

void holo_region_result_clear(HoloRegionResult *res) {
    if (res == NULL) {
        return;
    }
    free(res->page_rgb);
    free(res->crop_rgb);
    memset(res, 0, sizeof(*res));
}

/* ========================================================================= */
/* A02 registry registration                                                 */
/* ========================================================================= */

/* Obtains the crop for registration: stored region image first, then page
 * crop; retention-based unavailability is reported so the caller can skip. */
static HoloRegionError obtain_region_crop(const HoloRegionMap *map,
                                          const RegionRowInternal *r,
                                          unsigned char **crop_out, size_t *len_out,
                                          char *detail, size_t detail_len) {
    *crop_out = NULL;
    *len_out = 0;
    if (map->registry != NULL) {
        unsigned char *stored = NULL;
        size_t stored_len = 0;
        char ssha[65];
        char csha[65];
        long long iw = 0, ih = 0;
        HoloRegionError e = registry_resolve(map, r->region, "region-image", 0, r, &stored,
                                             &stored_len, ssha, csha, &iw, &ih, detail,
                                             detail_len);
        if (e == HOLO_REGION_OK) {
            long long expect = 0;
            if (!rect_pixel_bytes(r->w, r->h, &expect) ||
                (unsigned long long)stored_len != (unsigned long long)expect) {
                free(stored);
                set_err(detail, detail_len, "region-image facet length disagrees with rect");
                return HOLO_REGION_ERR_REGION_IMAGE_MISMATCH;
            }
            {
                /* Registry mode still binds the resolved retained facet to
                 * the table's optional region_images[] pin (section 4.3). */
                const RegionImageInternal *ri = find_region_image(map, r->region);
                if (ri != NULL && strcmp(ri->sha256, ssha) != 0) {
                    free(stored);
                    set_err(detail, detail_len,
                            "region image digest disagrees with table region_images pin");
                    return HOLO_REGION_ERR_REGION_IMAGE_MISMATCH;
                }
            }
            *crop_out = stored;
            *len_out = stored_len;
            return HOLO_REGION_OK;
        }
        if (!is_not_present(e) && e != HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT &&
            e != HOLO_REGION_ERR_IMAGE_MISSING_PAGE_IMAGE &&
            e != HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED &&
            e != HOLO_REGION_ERR_REGION_IMAGE_MISSING) {
            return e;
        }
        {
            unsigned char *crop = NULL;
            size_t crop_len = 0;
            char crop_sha[65];
            char page_csha[65];
            long long pw = 0, ph = 0;
            const PageImageInternal *rec = find_page_image(map, r->page);
            char obj[129];
            if (rec != NULL) {
                copy_cstr(obj, sizeof(obj), rec->object);
            } else {
                snprintf(obj, sizeof(obj), "page-%04lld", r->page);
            }
            e = registry_resolve(map, obj, "page-image", 1, r, &crop, &crop_len, crop_sha,
                                 page_csha, &pw, &ph, detail, detail_len);
            if (e == HOLO_REGION_OK) {
                const RegionImageInternal *ri = find_region_image(map, r->region);
                if (ri != NULL && strcmp(ri->sha256, crop_sha) != 0) {
                    free(crop);
                    set_err(detail, detail_len,
                            "region image digest disagrees with table region_images pin");
                    return HOLO_REGION_ERR_REGION_IMAGE_MISMATCH;
                }
                *crop_out = crop;
                *len_out = crop_len;
                return HOLO_REGION_OK;
            }
            if (is_not_present(e) || e == HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT ||
                e == HOLO_REGION_ERR_IMAGE_MISSING_PAGE_IMAGE ||
                e == HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED) {
                return strcmp(map->retention, HOLO_REGION_RETENTION_REGION_ONLY) == 0
                           ? HOLO_REGION_ERR_REGION_IMAGE_MISSING
                           : retention_page_error(map);
            }
            return e;
        }
    }
    {
        unsigned char *stored = NULL;
        size_t stored_len = 0;
        char stored_ref[256];
        int present = 0;
        HoloRegionError se = load_stored_region_file(map, r, &stored, &stored_len, stored_ref,
                                                     sizeof(stored_ref), &present, detail,
                                                     detail_len);
        if (se != HOLO_REGION_OK) {
            return se;
        }
        if (present) {
            *crop_out = stored;
            *len_out = stored_len;
            return HOLO_REGION_OK;
        }
        {
            LoadedPage lp;
            unsigned char *crop;
            size_t crop_len;
            HoloRegionError pe = fetch_page(map, r, &lp, detail, detail_len);
            if (pe != HOLO_REGION_OK) {
                if (pe == HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT ||
                    pe == HOLO_REGION_ERR_IMAGE_MISSING_PAGE_IMAGE ||
                    pe == HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED) {
                    return strcmp(map->retention, HOLO_REGION_RETENTION_REGION_ONLY) == 0
                               ? HOLO_REGION_ERR_REGION_IMAGE_MISSING
                               : retention_page_error(map);
                }
                return pe;
            }
            {
                HoloRegionError ce = crop_rgb_from_page(lp.rgb, lp.rgb_len, lp.width,
                                                        lp.height, r, &crop, &crop_len,
                                                        detail, detail_len);
                free(lp.rgb);
                if (ce != HOLO_REGION_OK) {
                    return ce;
                }
            }
            *crop_out = crop;
            *len_out = crop_len;
            return HOLO_REGION_OK;
        }
    }
}

static HoloRegionError translate_objref_error(HoloObjRefError oe, const char *detail,
                                              char *error, size_t error_len) {
    HoloRegionError re = holo_region_error_from_objref(oe);
    set_err(error, error_len, "%s", detail != NULL && detail[0] != '\0'
                                      ? detail
                                      : holo_region_error_name(re));
    return re;
}

HoloRegionError holo_region_map_register_objects(const HoloRegionMap *map,
                                                 HoloObjRefRegistry *reg,
                                                 const char *snapshot, char *error,
                                                 size_t error_len) {
    size_t i;
    char detail[256];
    detail[0] = '\0';
    if (map == NULL || reg == NULL || snapshot == NULL || snapshot[0] == '\0') {
        set_err(error, error_len, "null argument");
        return HOLO_REGION_ERR_INVALID_ARGUMENT;
    }
    if (strcmp(map->repo_status, "offline") == 0) {
        HoloRegionError e = strcmp(map->repo_kind, "external") == 0
                                ? HOLO_REGION_ERR_EXTERNAL_REPO_OFFLINE
                                : HOLO_REGION_ERR_REPO_NOT_MOUNTED;
        set_err(error, error_len, "%s", default_reason(e));
        return e;
    }
    if (strcmp(map->repo_status, "unmounted") == 0) {
        set_err(error, error_len, "repo is not mounted");
        return HOLO_REGION_ERR_REPO_NOT_MOUNTED;
    }
    /* Regions first: the ocr-text facets register the shared `pages` space.
     * Every object is registered with an explicit `introduced` list naming the
     * target snapshot, so A02 validates that the snapshot maps unit@generation
     * to this table's version (a wrong/unmapped snapshot fails before any
     * object is written). */
    for (i = 0; i < map->region_count; i++) {
        const RegionRowInternal *r = &map->regions[i];
        HoloObjRefFacetSpec facets[2];
        const char *introduced[1];
        size_t facet_count = 1;
        HoloObjRefObjectSpec spec;
        HoloObjRefError oe;
        char ebuf[200];
        unsigned char *crop = NULL;
        size_t crop_len = 0;
        HoloRegionError ce;
        introduced[0] = snapshot;
        memset(facets, 0, sizeof(facets));
        memset(&spec, 0, sizeof(spec));
        ebuf[0] = '\0';
        facets[0].role = "ocr-text";
        facets[0].content = r->text;
        facets[0].content_len = (size_t)r->text_bytes;
        facets[0].space = "pages";
        facets[0].space_bytes = map->text;
        facets[0].space_len = map->text_len;
        facets[0].has_span = 1;
        facets[0].span_start = r->line_start;
        facets[0].span_end = r->line_end;
        facets[0].page = r->page;
        facets[0].doc = r->doc;
        facets[0].region = r->region;
        facets[0].has_line_offset = 1;
        facets[0].line_offset = r->line_start;
        ce = obtain_region_crop(map, r, &crop, &crop_len, detail, sizeof(detail));
        if (ce == HOLO_REGION_OK) {
            facets[1].role = "region-image";
            facets[1].content = crop;
            facets[1].content_len = crop_len;
            facets[1].width = r->w;
            facets[1].height = r->h;
            facets[1].precision = "block";
            facets[1].page = r->page;
            facets[1].doc = r->doc;
            facets[1].region = r->region;
            facet_count = 2;
        } else if (holo_region_error_outcome(ce) == HOLO_OBJREF_OUTCOME_UNAVAILABLE) {
            /* No region image retained/derivable: register the text facet only. */
            crop = NULL;
        } else {
            free(crop);
            set_err(error, error_len, "region %s: %s", r->region,
                    detail[0] != '\0' ? detail : holo_region_error_name(ce));
            return ce;
        }
        spec.repo = map->repo;
        spec.object = r->region;
        spec.kind = "region";
        spec.unit = map->unit;
        spec.generation = map->generation;
        spec.facets = facets;
        spec.facet_count = facet_count;
        spec.introduced = introduced;
        spec.introduced_count = 1;
        oe = holo_objref_register_object(reg, &spec, ebuf, sizeof(ebuf));
        free(crop);
        if (oe != HOLO_OBJREF_OK) {
            return translate_objref_error(oe, ebuf, error, error_len);
        }
    }
    /* Page image objects (only pages whose image bytes are available). */
    for (i = 0; i < map->page_count; i++) {
        const PageImageInternal *pi = &map->pages[i];
        RegionRowInternal probe;
        LoadedPage lp;
        HoloRegionError pe;
        HoloObjRefFacetSpec facet;
        HoloObjRefObjectSpec spec;
        HoloObjRefError oe;
        char ebuf[200];
        const char *introduced[1];
        introduced[0] = snapshot;
        memset(&probe, 0, sizeof(probe));
        probe.page = pi->page;
        ebuf[0] = '\0';
        pe = fetch_page(map, &probe, &lp, detail, sizeof(detail));
        if (pe != HOLO_REGION_OK) {
            if (holo_region_error_outcome(pe) == HOLO_OBJREF_OUTCOME_UNAVAILABLE) {
                continue; /* missing page image: no page object registered */
            }
            set_err(error, error_len, "page %lld: %s", pi->page,
                    detail[0] != '\0' ? detail : holo_region_error_name(pe));
            return pe;
        }
        memset(&facet, 0, sizeof(facet));
        memset(&spec, 0, sizeof(spec));
        facet.role = "page-image";
        facet.content = lp.rgb;
        facet.content_len = lp.rgb_len;
        facet.width = pi->width;
        facet.height = pi->height;
        facet.precision = "block";
        facet.page = pi->page;
        if (pi->has_doc) {
            facet.doc = pi->doc;
        }
        spec.repo = map->repo;
        spec.object = pi->object;
        spec.kind = "page-image";
        spec.unit = map->unit;
        spec.generation = map->generation;
        spec.facets = &facet;
        spec.facet_count = 1;
        spec.introduced = introduced;
        spec.introduced_count = 1;
        oe = holo_objref_register_object(reg, &spec, ebuf, sizeof(ebuf));
        free(lp.rgb);
        if (oe != HOLO_OBJREF_OK) {
            return translate_objref_error(oe, ebuf, error, error_len);
        }
    }
    return HOLO_REGION_OK;
}
