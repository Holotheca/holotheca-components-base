#ifndef HOLO_REGION_MAP_H
#define HOLO_REGION_MAP_H

/*
 * holo-region-map: region table and text-hit -> region/page-image mapping
 * (M4.2 / A03) for the K1 contract `holo.object-ref.v1`
 * (holotheca-spec docs/object-refs-v1.md) and the A03 region table format
 * `holo.region-table.v1` (holotheca-spec docs/region-table-v1.md).
 *
 * A region table is an immutable, versioned description of one text version
 * (unit@generation, optionally pinned to a snapshot) that maps
 * (page, line_offset, match_offset, match_len) in the logical UTF-8 byte space
 * of `payload/pages.tsv` to:
 *
 *   - one block-level region (`region`, `page`, `doc`);
 *   - its region byte span [line_start, line_end) and text column bounds;
 *   - its whole-block rectangle [x, y, w, h] in the page-image space
 *     (origin top-left, x right, y down, integer pixels, RGB888);
 *   - the region crop (`region-image` content = decoded RGB888 crop bytes),
 *     obtained either by decoding the page image and cropping it, or from a
 *     retained region image ("region-only" retention), or through the A02
 *     object registry (page-image + rect-px selector / region-image facet).
 *
 * This module does not introduce a second content store.  A03 reuses A02
 * (object_refs.h / object_refs.c) to register region, page-image and
 * region-image objects and to resolve image content and crops:
 * `holo_region_map_register_objects()` registers every page image that has
 * bytes as a `page-image` facet (`page-0007`), and every region as an object
 * with an `ocr-text` facet (shared logical space `pages`, span
 * [line_start,line_end), page/doc/region/line_offset mapping) plus, when the
 * crop is obtainable, a `region-image` facet.  A map opened with
 * `cfg.registry` reads image bytes through A02 `holo_objref_resolve` instead of
 * the filesystem; both paths return the same RGB888 bytes and digests.
 *
 * Deliberate limits (never guessed):
 *   - v1 region tables only carry whole-block rectangles.  precision is
 *     `block` and `no_character_boxes` must be true; line/word/char requests
 *     are rejected PRECISION_NOT_AVAILABLE, and any table/row/field claiming a
 *     finer precision (or carrying char/word/line boxes such as `char_box`,
 *     `bbox`) is rejected PRECISION_CLAIM_VIOLATION.  A03 never derives a
 *     character box from a block rectangle, text length or image size.
 *   - the mapping is unique: the region table must contain exactly one region
 *     satisfying `line_start <= line_offset`, `line_start <= match_offset` and
 *     `match_offset + match_len <= line_end` (K1 section 5.2); the hit row's
 *     `page`/`doc`/`region` columns must agree with that region.  A hit with no
 *     such region is rejected (UNKNOWN_REGION / HIT_MISMATCH), never guessed.
 *   - unknown table versions, malformed tables, duplicate region ids,
 *     overlapping regions, bad UTF-8, a wrong text digest or a wrong version
 *     pin are rejected; they are never treated as "no hits".
 *
 * Availability states follow K1 section 6.4 and are reported distinctly:
 *   - available: page image / crop bytes are present and verified;
 *   - text-only retention (`IMAGE_TEXT_ONLY_VARIANT`, reason
 *     `text_only_variant`): the unit carries no image bytes at all;
 *   - missing page image in a page-preserving table
 *     (`IMAGE_MISSING_PAGE_IMAGE`, reason `missing_page_image`): the text row
 *     and region rectangle exist, the page-image bytes are absent; a retained
 *     region image (`region_images` / registry `region-image` facet) can still
 *     satisfy a region-image request while the page image stays unavailable;
 *   - region-only retention (`image_retention: "region-only"`): page images
 *     are deliberately not retained; page-image requests report
 *     `PAGE_IMAGE_NOT_RETAINED` (reason `page_image_not_retained`), while a
 *     region-image request succeeds from the retained region crop (or reports
 *     `REGION_IMAGE_MISSING`, reason `missing_region_image`, when that region's
 *     crop was not retained, including when its declared `region_images[]`
 *     file is missing: then `region_image_state=unavailable`,
 *     `region_image_error=120`, `page_image_state=unavailable`,
 *     `page_image_error=119`, `page_image_reason=page_image_not_retained`).
 *     This is kept distinct from missing_page_image;
 *   - external repo offline (`EXTERNAL_REPO_OFFLINE`, reason
 *     `external_repo_offline`) and local repo not mounted (`REPO_NOT_MOUNTED`,
 *     reason `repo_not_mounted`): context makes the version unavailable;
 *   - wrong version pin (`VERSION_NOT_FOUND`) and wrong text bytes under a
 *     matching pin (`DIGEST_MISMATCH`);
 *   - hit/offset/range failures: `BYTE_RANGE_INVALID`,
 *     `BYTE_RANGE_OUT_OF_BOUNDS`, `BYTE_RANGE_NOT_ON_CHAR_BOUNDARY`,
 *     `INVALID_UTF8`, `HIT_MISMATCH` (reasons `offset_mismatch`,
 *     `page_mismatch`, `search_mismatch`, `region_mismatch`),
 *     `UNKNOWN_REGION`, `REGION_MISMATCH`.
 *
 * Error convention (same as A02): entry points return a HoloRegionError
 * (0 == OK).  K1 codes keep the K1 numeric values and names; module-level
 * codes start at 110 and are clearly named (never pretending to be K1 codes).
 * The optional `error` buffer receives a human-readable detail message.
 * Outcome follows K1 section 3.3/11.2: OK, unavailable (the K1 availability
 * codes plus PAGE_IMAGE_NOT_RETAINED / REGION_IMAGE_MISSING) or rejected.
 *
 * Identity guards (K1 section 2.2(4), same codes and order as A01/A02): a
 * snapshot id starting with "cursor" (case-insensitive) is a call cursor, not
 * an identity -> CURSOR_NOT_IDENTITY; URL/path forms -> URL_NOT_IDENTITY /
 * PATH_NOT_IDENTITY; mutable pointers (`CURRENT`/`FALLBACK`/`latest`/`*`) ->
 * MUTABLE_CURRENT_FORBIDDEN.  Object/region/page-object ids in chunk/volume
 * form (`*.chunk`, `*.holoset`, `*.part-*`) -> VOLUME_NOT_IDENTITY, `part-NNNN`
 * -> PART_NOT_IDENTITY; those guards run before the plain pattern check and
 * before any lookup, for table fields (`repo`, `text_version.snapshot`,
 * `regions[].region`, `page_images[].object`), the caller's `registry_snapshot`
 * and query `snapshot`.
 *
 * Threading/ownership: a map handle is immutable after open and owned by one
 * caller; reads never write.  Byte buffers returned in HoloRegionResult are
 * malloc'd and owned by the caller (`holo_region_result_clear`); mutating them
 * never changes the map.  `holo_region_map_register_objects` is the only
 * mutating entry and writes only to the A02 registry passed by the caller.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#include "holo/object_refs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HOLO_REGION_TABLE_FORMAT "holo.region-table.v1"
#define HOLO_REGION_TABLE_FORMAT_FILE "region-table.json"

/* Precision names (K1 section 6.3 order: block < line < word < char). */
#define HOLO_REGION_PRECISION_BLOCK "block"
#define HOLO_REGION_PRECISION_LINE "line"
#define HOLO_REGION_PRECISION_WORD "word"
#define HOLO_REGION_PRECISION_CHAR "char"

/* Retention variant names (K1 section 11.2 plus A03 region-only). */
#define HOLO_REGION_RETENTION_PAGE_PRESERVING "page-preserving"
#define HOLO_REGION_RETENTION_TEXT_ONLY "text-only"
#define HOLO_REGION_RETENTION_REGION_ONLY "region-only"

/* ------------------------------------------------------------------------- */
/* Error codes                                                               */
/*                                                                           */
/* K1 codes reused by value/name from A01 section 11.1 (via object_refs.h); */
/* region module codes start at 110.  Codes 100..107 belong to A02's registry */
/* and are translated to region codes 130..135 (never returned raw).         */
/* ------------------------------------------------------------------------- */
typedef enum {
    HOLO_REGION_OK = 0,
    /* ---- K1 section 11.1 codes this module can return ---- */
    HOLO_REGION_ERR_REF_FORMAT_INVALID = HOLO_OBJREF_ERR_REF_FORMAT_INVALID,           /* 1 */
    HOLO_REGION_ERR_REF_FIELD_REQUIRED = HOLO_OBJREF_ERR_REF_FIELD_REQUIRED,           /* 3 */
    HOLO_REGION_ERR_REF_FIELD_UNKNOWN = HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN,             /* 4 */
    HOLO_REGION_ERR_REF_TYPE_INVALID = HOLO_OBJREF_ERR_REF_TYPE_INVALID,               /* 5 */
    HOLO_REGION_ERR_REPO_ID_INVALID = HOLO_OBJREF_ERR_REPO_ID_INVALID,                 /* 6 */
    HOLO_REGION_ERR_OBJECT_ID_INVALID = HOLO_OBJREF_ERR_OBJECT_ID_INVALID,             /* 7 */
    HOLO_REGION_ERR_PATH_NOT_IDENTITY = HOLO_OBJREF_ERR_PATH_NOT_IDENTITY,             /* 8 */
    HOLO_REGION_ERR_URL_NOT_IDENTITY = HOLO_OBJREF_ERR_URL_NOT_IDENTITY,               /* 9 */
    HOLO_REGION_ERR_VOLUME_NOT_IDENTITY = HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY,         /* 10 */
    HOLO_REGION_ERR_PART_NOT_IDENTITY = HOLO_OBJREF_ERR_PART_NOT_IDENTITY,             /* 11 */
    HOLO_REGION_ERR_CURSOR_NOT_IDENTITY = HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY,         /* 12 */
    HOLO_REGION_ERR_MUTABLE_CURRENT_FORBIDDEN = HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN, /* 13 */
    HOLO_REGION_ERR_VERSION_KIND_FORBIDDEN = HOLO_OBJREF_ERR_VERSION_KIND_FORBIDDEN,   /* 14 */
    HOLO_REGION_ERR_GENERATION_ID_INVALID = HOLO_OBJREF_ERR_GENERATION_ID_INVALID,     /* 15 */
    HOLO_REGION_ERR_SNAPSHOT_ID_INVALID = HOLO_OBJREF_ERR_SNAPSHOT_ID_INVALID,         /* 16 */
    HOLO_REGION_ERR_REPO_NOT_MOUNTED = HOLO_OBJREF_ERR_REPO_NOT_MOUNTED,               /* 22 */
    HOLO_REGION_ERR_EXTERNAL_REPO_OFFLINE = HOLO_OBJREF_ERR_EXTERNAL_REPO_OFFLINE,     /* 23 */
    HOLO_REGION_ERR_REPO_UNKNOWN = HOLO_OBJREF_ERR_REPO_UNKNOWN,                       /* 21 */
    HOLO_REGION_ERR_VERSION_NOT_FOUND = HOLO_OBJREF_ERR_VERSION_NOT_FOUND,             /* 24 */
    HOLO_REGION_ERR_VERSION_NOT_RETAINED = HOLO_OBJREF_ERR_VERSION_NOT_RETAINED,       /* 25 */
    HOLO_REGION_ERR_UNIT_UNKNOWN = HOLO_OBJREF_ERR_UNIT_UNKNOWN,                       /* 26 */
    HOLO_REGION_ERR_OBJECT_NOT_FOUND = HOLO_OBJREF_ERR_OBJECT_NOT_FOUND,               /* 28 */
    HOLO_REGION_ERR_OBJECT_NOT_IN_VERSION = HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION,     /* 29 */
    HOLO_REGION_ERR_FACET_NOT_FOUND = HOLO_OBJREF_ERR_FACET_NOT_FOUND,                 /* 30 */
    HOLO_REGION_ERR_BYTE_RANGE_INVALID = HOLO_OBJREF_ERR_BYTE_RANGE_INVALID,           /* 32 */
    HOLO_REGION_ERR_BYTE_RANGE_OUT_OF_BOUNDS = HOLO_OBJREF_ERR_BYTE_RANGE_OUT_OF_BOUNDS, /* 33 */
    HOLO_REGION_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY = HOLO_OBJREF_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY, /* 35 */
    HOLO_REGION_ERR_INVALID_UTF8 = HOLO_OBJREF_ERR_INVALID_UTF8,                       /* 36 */
    HOLO_REGION_ERR_DIGEST_FORMAT_INVALID = HOLO_OBJREF_ERR_DIGEST_FORMAT_INVALID,     /* 37 */
    HOLO_REGION_ERR_DIGEST_MISMATCH = HOLO_OBJREF_ERR_DIGEST_MISMATCH,                 /* 38 */
    HOLO_REGION_ERR_RECT_INVALID = HOLO_OBJREF_ERR_RECT_INVALID,                       /* 39 */
    HOLO_REGION_ERR_RECT_OUT_OF_BOUNDS = HOLO_OBJREF_ERR_RECT_OUT_OF_BOUNDS,           /* 40 */
    HOLO_REGION_ERR_COORDINATE_SPACE_INVALID = HOLO_OBJREF_ERR_COORDINATE_SPACE_INVALID, /* 41 */
    HOLO_REGION_ERR_PRECISION_REQUIRED = HOLO_OBJREF_ERR_PRECISION_REQUIRED,           /* 42 */
    HOLO_REGION_ERR_PRECISION_NOT_AVAILABLE = HOLO_OBJREF_ERR_PRECISION_NOT_AVAILABLE, /* 43 */
    HOLO_REGION_ERR_PRECISION_CLAIM_VIOLATION = HOLO_OBJREF_ERR_PRECISION_CLAIM_VIOLATION, /* 44 */
    HOLO_REGION_ERR_IMAGE_TEXT_ONLY_VARIANT = HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT, /* 45 */
    HOLO_REGION_ERR_IMAGE_MISSING_PAGE_IMAGE = HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE, /* 46 */
    /* ---- region module codes (NOT K1 codes) ---- */
    HOLO_REGION_ERR_TABLE_FORMAT_UNKNOWN = 110,   /* not holo.region-table.v1; never read as v1 */
    HOLO_REGION_ERR_TABLE_CORRUPT = 111,          /* malformed/inconsistent table or region data */
    HOLO_REGION_ERR_IO = 112,                     /* file read/write failure */
    HOLO_REGION_ERR_INVALID_ARGUMENT = 113,       /* NULL/out-of-range argument or missing source */
    HOLO_REGION_ERR_OUT_OF_MEMORY = 114,
    HOLO_REGION_ERR_HIT_MISMATCH = 115,           /* hit offsets/page/needle/region inconsistent with text */
    HOLO_REGION_ERR_UNKNOWN_REGION = 116,         /* no unique region contains the hit (never guessed) */
    HOLO_REGION_ERR_REGION_MISMATCH = 117,        /* expected region id differs from the mapped region */
    HOLO_REGION_ERR_PAGE_UNKNOWN = 118,           /* page not present in the text/region table */
    HOLO_REGION_ERR_PAGE_IMAGE_NOT_RETAINED = 119, /* region-only retention: page image deliberately absent */
    HOLO_REGION_ERR_REGION_IMAGE_MISSING = 120,   /* region-only retention: this region's crop not retained */
    HOLO_REGION_ERR_REGION_IMAGE_MISMATCH = 121,  /* retained crop bytes/digest disagree with the region */
    HOLO_REGION_ERR_IMAGE_DECODE = 122,           /* PNG/raw image bytes malformed */
    HOLO_REGION_ERR_UNSUPPORTED_PHASE = 123,      /* reserved; not returned by A03 entry points */
    /* ---- translated A02 registry codes ---- */
    HOLO_REGION_ERR_REGISTRY_FORMAT_UNKNOWN = 130,
    HOLO_REGION_ERR_REGISTRY_CORRUPT = 131,
    HOLO_REGION_ERR_REGISTRY_IO = 132,
    HOLO_REGION_ERR_REGISTRATION_CONFLICT = 133,
    HOLO_REGION_ERR_REGISTRY_NOT_FOUND = 134,
    HOLO_REGION_ERR_REGISTRY_UNSUPPORTED = 135
} HoloRegionError;

/* K1 machine-readable name ("IMAGE_MISSING_PAGE_IMAGE", ...) or module name
 * ("TABLE_CORRUPT", ...); never NULL. */
const char *holo_region_error_name(HoloRegionError error);

/* Outcome class implied by an error (K1 section 3.3): OK for OK; UNAVAILABLE
 * for the K1 availability reasons plus PAGE_IMAGE_NOT_RETAINED and
 * REGION_IMAGE_MISSING; REJECTED otherwise. */
HoloObjRefOutcome holo_region_error_outcome(HoloRegionError error);

/* Maps an A02 HoloObjRefError to the region error space (K1 codes 1..64 keep
 * their value; A02 module codes 100..107 map to region codes 130..135; A02
 * 102 IO maps to 112). */
HoloRegionError holo_region_error_from_objref(HoloObjRefError error);

/* Precision helpers (K1 section 6.3): 0 = block, 1 = line, 2 = word, 3 = char,
 * -1 = unknown string. */
int holo_region_precision_rank(const char *precision);
/* 1 when request is not finer than available; 0 when finer/-1 when unknown. */
int holo_region_precision_allowed(const char *available, const char *requested);

/* ------------------------------------------------------------------------- */
/* Minimal PNG decoder (8-bit RGB, non-interlaced)                            */
/* ------------------------------------------------------------------------- */

/*
 * Decodes a PNG image to row-major RGB888 bytes (no padding, no alpha, length
 * width*height*3) and returns it in a malloc'd buffer owned by the caller.
 * Supported: colour type 2 (RGB), bit depth 8, non-interlaced, filter types
 * 0..4, zlib-wrapped deflate with stored/fixed/dynamic blocks.  Chunk CRCs
 * and the zlib Adler-32 are verified.  Anything else (palette/grey/alpha/
 * interlaced/truncated/corrupt) is rejected with HOLO_REGION_ERR_IMAGE_DECODE
 * (or HOLO_REGION_ERR_INVALID_ARGUMENT for NULL arguments).
 */
HoloRegionError holo_region_png_decode(const unsigned char *png, size_t len,
                                       unsigned char **rgb_out,
                                       size_t *rgb_len, long long *width,
                                       long long *height, char *error,
                                       size_t error_len);

/* ------------------------------------------------------------------------- */
/* Region rows (read-only introspection)                                     */
/* ------------------------------------------------------------------------- */
typedef struct HoloRegionRow {
    char region[129];
    char doc[64];
    long long page;
    long long line_start;
    long long line_end;
    long long rect_x;
    long long rect_y;
    long long rect_w;
    long long rect_h;
    char precision[16]; /* available precision, "block" in v1 */
    long long text_col_start; /* first row text column start in the space */
    long long text_col_end;   /* last row text column end in the space */
    char text_sha256[65];     /* sha256 of the region logical text (LF-joined) */
    long long text_bytes;     /* length of the region logical text */
} HoloRegionRow;

/* ------------------------------------------------------------------------- */
/* Map handle and open configuration                                         */
/* ------------------------------------------------------------------------- */
typedef struct HoloRegionMap HoloRegionMap;

typedef struct HoloRegionMapConfig {
    /* Region table bytes (canonical JSON) or a path to them; one is required.
     * When both are set, table_json wins: a non-NULL table_json is used (and
     * must have table_len > 0; table_len == 0 is INVALID_ARGUMENT), and
     * table_path is ignored.  table_path is read only when table_json is NULL.
     * Table bytes are read with a 64 MiB per-file cap (table_path, text.path,
     * page image and retained region image files alike); larger files fail
     * with IO_ERROR (112). */
    const char *table_json;
    size_t table_len;
    const char *table_path;
    /* Optional pin on the exact region table bytes (64 lowercase hex). */
    const char *table_sha256;
    /* Logical text bytes (payload/pages.tsv).  When NULL the bytes are read
     * from root_dir + table.text.path. */
    const unsigned char *text_bytes;
    size_t text_len;
    /* Base directory for relative table paths (text, page images, region
     * images).  May be NULL when text_bytes is supplied and images come from
     * cfg.registry. */
    const char *root_dir;
    /* Optional A02 registry: when set, page/region image bytes are resolved
     * through holo_objref_resolve instead of the filesystem.  registry_snapshot
     * is then required and is used as the snapshot version pin and as the
     * membership snapshot for registration. */
    const HoloObjRefRegistry *registry;
    const char *registry_snapshot;
    /* Optional availability context override: "mounted", "offline" or
     * "unmounted".  NULL => table repo_kind external defaults to "offline",
     * local defaults to "mounted". */
    const char *repo_status;
} HoloRegionMapConfig;

/*
 * Loads, validates and opens a region table.
 *
 * Validation order: table bytes/pin -> JSON -> format -> closed field sets and
 * types -> repo/version/identity guards (K1 section 2.2(4): mutable pointers,
 * path/URL, cursor-prefixed snapshot -> CURSOR_NOT_IDENTITY, object/region/
 * page-object chunk/volume/part forms -> VOLUME_NOT_IDENTITY /
 * PART_NOT_IDENTITY) -> coordinate space -> precision claims ->
 * retention/page/region consistency -> text bytes (length, digest, UTF-8,
 * CRLF rows, columns) -> region spans vs text rows -> page/region image
 * declarations.  See docs/region-table-v1.md for every rejection code.
 * Region rect components are bounded by 2147483647 (2^31-1) and checked
 * against the declared page image with overflow-safe comparisons; overflow or
 * out-of-page rectangles are RECT_OUT_OF_BOUNDS (40).
 *
 * `*out` is set only on success.  `error` may be NULL.  Reads no data files
 * other than the table and text when needed; never writes.
 */
HoloRegionError holo_region_map_open(const HoloRegionMapConfig *cfg,
                                     HoloRegionMap **out, char *error,
                                     size_t error_len);

/* Frees the handle; does not write.  NULL is accepted. */
void holo_region_map_close(HoloRegionMap *map);

/* Read-only accessors; pointers are owned by the map and valid until close. */
const char *holo_region_map_repo(const HoloRegionMap *map);
const char *holo_region_map_unit(const HoloRegionMap *map);
const char *holo_region_map_generation(const HoloRegionMap *map);
const char *holo_region_map_snapshot(const HoloRegionMap *map);
const char *holo_region_map_image_retention(const HoloRegionMap *map);
const char *holo_region_map_table_sha256(const HoloRegionMap *map);
size_t holo_region_map_region_count(const HoloRegionMap *map);
size_t holo_region_map_page_image_count(const HoloRegionMap *map);

/* Writes region row `index` (sorted by line_start) to `out`.  Out of range
 * returns HOLO_REGION_ERR_REGISTRY_NOT_FOUND (134) -- the module-code reuse
 * documented in docs/region-table-v1.md section 6.2; it does not mean an A02
 * registry failure.  `out` must not be NULL (INVALID_ARGUMENT otherwise). */
HoloRegionError holo_region_map_row(const HoloRegionMap *map, size_t index,
                                    HoloRegionRow *out);

/* Looks up one region by id; HOLO_REGION_ERR_REGISTRY_NOT_FOUND (134) when
 * absent (same documented module-code reuse as holo_region_map_row). */
HoloRegionError holo_region_map_find_region(const HoloRegionMap *map,
                                            const char *region,
                                            HoloRegionRow *out);

/* ------------------------------------------------------------------------- */
/* Hit -> region lookup                                                      */
/* ------------------------------------------------------------------------- */

typedef enum {
    HOLO_REGION_WANT_MAPPING = 0,      /* region + rect + text spans only */
    HOLO_REGION_WANT_REGION_IMAGE = 1, /* region crop RGB888 (page crop or retained) */
    HOLO_REGION_WANT_PAGE_IMAGE = 2    /* whole page RGB888 */
} HoloRegionWant;

typedef struct HoloRegionQuery {
    /* Text version pin (required): unit + generation; optional snapshot.
     * Must match the table text_version (K1 generation/snapshot pin). */
    const char *unit;
    const char *generation;
    const char *snapshot;
    /* Optional pin on the logical text digest (64 lowercase hex). */
    const char *text_sha256;
    /* Search.v2-style hit in the logical byte space: row head, needle start,
     * needle length (>= 1). */
    long long page;
    long long line_offset;
    long long match_offset;
    long long match_len;
    /* Optional needle pin: must equal the selected bytes and match_len. */
    const char *needle;
    /* Optional expected region id; a different mapped region is
     * REGION_MISMATCH. */
    const char *region;
    /* Optional requested precision (NULL => "block").  Requests finer than the
     * table's available precision are PRECISION_NOT_AVAILABLE. */
    const char *precision;
    HoloRegionWant want;
} HoloRegionQuery;

typedef enum {
    HOLO_REGION_IMAGE_NOT_REQUESTED = 0,
    HOLO_REGION_IMAGE_AVAILABLE = 1,
    HOLO_REGION_IMAGE_UNAVAILABLE = 2
} HoloRegionImageState;

typedef struct HoloRegionResult {
    HoloObjRefOutcome outcome; /* ok | unavailable | rejected */
    HoloRegionError error;     /* HOLO_REGION_OK when outcome == ok */
    char error_name[40];
    char error_detail[256];
    char reason[48]; /* availability / mismatch reason; "" when none */

    /* Text version identity. */
    char repo[65];
    char unit[65];
    char generation[128];
    char snapshot[129];
    char content_version[200]; /* "<unit>@<generation>" */
    char text_sha256[65];

    /* Hit (filled whenever the hit row was resolved, even if region/image
     * fail later). */
    int has_hit;
    long long page;
    long long line_offset;
    long long match_offset;
    long long match_len;
    long long row_start;
    long long row_end;
    long long text_start; /* text column of the hit row */
    long long text_end;
    char doc[64];

    /* Region (filled when has_region). No character/word/line boxes exist. */
    int has_region;
    char region[129];
    long long line_start;
    long long line_end;
    long long text_col_start;
    long long text_col_end;
    long long rect_x;
    long long rect_y;
    long long rect_w;
    long long rect_h;
    char coordinate_space[32]; /* "page-image" */
    char precision[16];        /* available precision, "block" in v1 */
    char requested_precision[16];
    char region_text_sha256[65];
    long long region_text_bytes;

    /* Page image status (independent of the overall result). */
    HoloRegionImageState page_image_state;
    HoloRegionError page_image_error;
    char page_image_reason[48];
    char page_image_ref[256];   /* relative path (files) or "object#facet" (registry) */
    char page_image_sha256[65]; /* stored encoding digest when known (PNG file) */
    char page_rgb_sha256[65];   /* decoded RGB888 digest when known */
    long long page_width;
    long long page_height;
    unsigned char *page_rgb; /* owned; only set for WANT_PAGE_IMAGE */
    size_t page_rgb_len;

    /* Region crop status (independent; represents the region-image facet). */
    HoloRegionImageState region_image_state;
    HoloRegionError region_image_error;
    char region_image_reason[48];
    char region_image_source[32]; /* "page-crop", "stored-region-image",
                                   * "registry-region-image",
                                   * "registry-page-crop" */
    char region_image_ref[256];
    char crop_rgb_sha256[65];
    long long crop_bytes;
    unsigned char *crop_rgb; /* owned; set for region-image requests */
    size_t crop_rgb_len;
} HoloRegionResult;

/*
 * Locates the region for a hit and (per `want`) obtains the region crop
 * and/or the page image.  The return value is the overall error code; result
 * is always populated as far as the failure point allows.  On success
 * result->outcome is ok and result->error is OK.  On an unavailable state the
 * return value is the availability code (outcome unavailable), mapping fields
 * remain filled when the mapping itself succeeded, and no target bytes are
 * returned.  On a rejection (outcome rejected) no target bytes are returned.
 * `page_image_state` and `region_image_state` are reported independently:
 * with want=REGION_IMAGE a retained/paged region crop can succeed (outcome ok)
 * while the page image state reports 46/119/45; callers (A05/J01) must read
 * page_image_state, page_image_error and page_image_reason, not only the
 * overall outcome.  With want=REGION_IMAGE on a region-only table whose
 * declared retained crop file is missing, the overall code is 120 and both
 * states are unavailable (region 120/missing_region_image, page 119/
 * page_image_not_retained).
 *
 * `result` must not be NULL and should be zero-initialised; call
 * holo_region_result_clear() afterwards.  `error` may be NULL.
 */
HoloRegionError holo_region_locate(const HoloRegionMap *map,
                                   const HoloRegionQuery *query,
                                   HoloRegionResult *result, char *error,
                                   size_t error_len);

/* Releases page_rgb/crop_rgb and zeroes the struct.  Safe on zeroed input. */
void holo_region_result_clear(HoloRegionResult *result);

/* ------------------------------------------------------------------------- */
/* A02 registry integration                                                  */
/* ------------------------------------------------------------------------- */

/*
 * Registers this table's content into an A02 registry (object_refs.h) under
 * `snapshot`:
 *
 *   - page objects `page-0007` (kind "page-image", facet `page-image`) for
 *     every page image whose bytes are available (in text-only / region-only
 *     tables and for a missing page image there is no page object);
 *   - region objects named by `region` (kind "region") with an `ocr-text`
 *     facet (content = region logical text; shared logical space `pages` =
 *     the full text bytes; span [line_start,line_end); page/doc/region and
 *     line_offset mapping) and, when the crop is obtainable, a `region-image`
 *     facet (content = crop RGB888; width/height = rect w/h; precision block).
 *
 * Content is content-addressed and deduplicated by A02 (p03r02 and p07r01
 * share one crop and one text blob).  The caller must have added the repo
 * (`map->repo`) and the snapshot (`snapshot`, mapping unit@generation) to the
 * registry first; A02 errors are translated into region errors (same K1
 * values for 1..64; registry module codes 130..135).  Idempotent for an
 * identical registration (A02 semantics).  The map is read-only; only `reg`
 * is mutated.  Registration is atomic per object in A02; a failure leaves the
 * previous registry state visible.
 */
HoloRegionError holo_region_map_register_objects(const HoloRegionMap *map,
                                                 HoloObjRefRegistry *reg,
                                                 const char *snapshot,
                                                 char *error,
                                                 size_t error_len);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_REGION_MAP_H */
