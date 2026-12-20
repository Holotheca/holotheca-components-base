#ifndef HOLO_OBJECT_REFS_H
#define HOLO_OBJECT_REFS_H

/*
 * holo-object-refs: object and representation registration (M4.1 / A02) for
 * the K1 contract `holo.object-ref.v1` (holotheca-spec docs/object-refs-v1.md).
 *
 * This module is the registry that gives logical objects, their facets and
 * their content digests a stable home, and resolves `holo.object-ref.v1`
 * references against it.  It reuses the existing component primitives:
 *
 *   - holo-sha256 (sha256.c)  every content digest and integrity check;
 *   - holo-json   (json.c)    parsing of the registry manifest;
 *   - holo-io     (io.c)      UTF-8 paths, atomic file replacement;
 *   - holo-set    (set.c)     content bytes live in a HOLOCHN1 chunk
 *                             (`blobs.chunk`), one content-addressed entry
 *                             `blobs/<sha256>` per digest, deduplicated.
 *
 * A02 defines an *independent* object-registration format, not a mutation of
 * the existing holo-store files: a registry is a directory containing
 *
 *   FORMAT         "HOLOOBJREG1\n"           registry format marker
 *   registry.json  holo.object-registry.v1   single commit point (versioned)
 *   blobs.chunk    HOLOCHN1 chunk            content-addressed bytes
 *
 * `registry.json` is the only mutable metadata file and is replaced atomically
 * (write temp + holo_file_replace_atomic).  Content is written first; a
 * manifest that never reaches the replacement point leaves the previous state
 * visible and at most an unreferenced (orphan) blob inside the chunk, which
 * K1 §10.5 permits.  Readers only ever see "old state complete" or "new state
 * complete"; an interrupted registration never leaves half an object/facet/
 * binding/promotion record.  Unknown FORMAT / unknown manifest `format` /
 * corrupt registry files are rejected, never guessed.
 *
 * Relationship to holo-store (store.c) and holo-set (set.c):
 *   - Object nodes are records of this registry (id, kind, unit, facets,
 *     version bindings, promotions).  store.c nodes.jsonl is flat props and
 *     cannot carry facet/version/promotion semantics, so A02 does not write
 *     or alter store files.  A store node id that matches the K1 object id
 *     pattern can be registered as an object id; the registry does not copy
 *     or rename store data, and both formats can coexist in one repository.
 *   - Content bytes are not a new blob format: they are stored as entries
 *     `blobs/<sha256>` in a HOLOCHN1 chunk, the same container `.holoset`
 *     chunks use and the same content-addressed shape as the v2 holoset
 *     manifest `blobs` table.  Identical bytes (one digest) are stored once
 *     (`stored_copies == 1`) no matter how many objects, facets or repos
 *     reference them; object identity and provenance are never merged by
 *     dedup.
 *
 * Scope actually implemented by A02 (see docs on each API and evidence/A02):
 *   - repo registration (local/external, mounted/offline status) and an
 *     explicit mounted-snapshot pointer; CURRENT/FALLBACK/`latest`/`*` are
 *     never used to resolve a reference;
 *   - snapshot registration (id, committed/reclaimed status, retention
 *     variant, unit@generation map, optional source digest pins); a pin is
 *     checked against every registered logical space for the snapshot's
 *     unit@generation pairs whose source matches, and any mismatch is
 *     SNAPSHOT_CORRUPT (a pin whose source has no registered space is not
 *     verifiable by A02; a text read that needs that missing space still
 *     fails SNAPSHOT_CORRUPT);
 *   - logical byte spaces (unit/source/generation -> content blob), facet
 *     registration for all six K1 roles, content dedup and one-blob reuse;
 *   - reference validation in the K1 §3.2 order, including identity guards
 *     (path/URL/volume/part/cursor/CURRENT/FALLBACK/latest/`*`) before lookup,
 *     forbidden identity forms beat unknown fields, unknown ref versions,
 *     digest format, selector roles/shapes;
 *   - resolution of snapshot pins and generation pins (mounted snapshot
 *     context), object version membership, default/explicit facet selection,
 *     `utf8-bytes` selection over the logical byte space (bounds, span,
 *     UTF-8 code-point boundaries, UTF-8 validity), `rect-px` selection over
 *     a page-image facet (bounds, block/line/word/char precision, RGB888
 *     crop), content/selected digest pins;
 *   - image availability outcomes known to the registry: text-only snapshots
 *     -> IMAGE_TEXT_ONLY_VARIANT, page-preserving snapshots without bytes ->
 *     IMAGE_MISSING_PAGE_IMAGE; text facets stay readable in both cases;
 *   - facet -> node promotion (`promoted_from`): a new object that shares the
 *     existing content blob, logical space, span and digest, with the old
 *     facet reference resolving unchanged; idempotent re-promotion; the node
 *     may carry its own annotations without touching the source facet; the
 *     provenance edge pins the source content digest (`to_content_sha256`,
 *     K1 §7.1) and records optional operation_ref / recorded_at / recorded_by;
 *   - index entries with K1 §4.4 logical-hit dedup: key
 *     (repo, resolved snapshot, unit, space key, start, end, needle); canonical
 *     entry is the facet route when present, other entries are aliases; two
 *     different positions with identical content are never merged; a needle
 *     must occur in the selected bytes when the entry is added, and open()
 *     re-validates every entry's target (ghost/dangling entries are corrupt);
 *   - failing-registration atomicity, corrupt/unknown-format rejection,
 *     idempotent re-registration, and read-only resolution (reads never write).
 *
 * Not implemented by A02 (deferred to the named cards; do not read this
 * module as claiming them):
 *   - A03: region-table parsing, text offset -> region -> page mapping from
 *     `regions.tsv`, PNG decoding, extracting page/region image bytes from
 *     unit storage.  A02 stores whatever image bytes the caller registers;
 *     rect-px crops those registered RGB888 bytes.  The G01 600x800 page and
 *     `17926ba7...` crop digest are not produced here.
 *   - A04: compositions, structural edges/cycles/budgets, provenance graph
 *     traversal, read-dependency evaluation, partial/degraded composite
 *     results.  A02 only records `promoted_from` edges and can enumerate
 *     them: the K1 §7.1 pin and optional operation_ref/recorded_at/recorded_by
 *     are stored for `promoted_from`; other provenance kinds, provenance
 *     graph traversal and derivation records remain A04/A05.  Annotation
 *     storage here is a per-object key/value map; ordered composition-item
 *     annotations remain A04's.
 *   - A05: derivations, external import / plugin single-call registration,
 *     derived-record completeness, enhanced-image derivation checks,
 *     invocation counting, `holo.derivation.v1` records.
 *   - C/D: GC/retention/leases/writer locks, cross-repo pools, snapshots
 *     changing state after registration (A02 snapshots are fixed records;
 *     a "reclaimed" snapshot is registered as such).
 *   - The K1 codes for those later phases exist in the enum for a stable
 *     name mapping but are not returned by the A02 entry points below.
 *
 * Limits (documented, checked, never silently truncated): identity fields use
 * the K1 maximum lengths (repo 64, object 128, snapshot 128, unit 64 bytes;
 * generation up to 127 bytes, i.e. `gen-` plus at most 123 digits - K1 sets
 * no digit bound, A02's registration capacity is stated here and in
 * evidence/A02); entry_id and annotation keys are at most 64 bytes; needles
 * are non-empty UTF-8 of at most 255 bytes; at most 8 facets per object (the
 * six K1 roles plus room), 64 explicit `introduced` snapshots per object, 8
 * annotations per object (value <= 1023 bytes), 16 units and 16 pins per
 * snapshot.  Values over a limit are rejected with the documented error code
 * (never truncated).  Counts of repos/snapshots/spaces/objects/bindings/index
 * entries are dynamic.
 *
 * Error convention: entry points return a HoloObjRefError (0 == OK).  K1
 * error names are exactly the strings of the K1 §11.1 table; module-level
 * codes are clearly named and never pretend to be K1 codes.  The optional
 * `error` buffer receives a human-readable detail message (UTF-8, NUL
 * terminated when `error_len > 0`); it is informational, the enum is the
 * machine contract.  Outcomes follow K1 §3.3/§11.2: a single-reference
 * resolution returns ok, unavailable or rejected.  The seven K1 §11.1 codes
 * whose default outcome is `unavailable` (REPO_NOT_MOUNTED,
 * EXTERNAL_REPO_OFFLINE, VERSION_NOT_RETAINED, IMAGE_TEXT_ONLY_VARIANT,
 * IMAGE_MISSING_PAGE_IMAGE, REQUIRED_DEPENDENCY_MISSING, PLUGIN_NOT_INSTALLED)
 * produce outcome=unavailable with that specific error; every other rejection
 * produces outcome=rejected.  `degraded`/`partial` are composites owned by
 * A04/A05 and are not produced by A02.
 *
 * Threading/ownership: a registry handle is owned by one caller.  Writes are
 * single-writer; callers serialize writers (locks are C/D).  A handle keeps
 * the manifest it last committed, so a reader handle keeps resolving the
 * snapshots it knew even while another handle appends new blobs (the chunk
 * rewrite always retains every previously referenced blob).  Reads never
 * modify files and `const HoloObjRefRegistry *` is enforced by the API.
 * Content returned by resolve is a fresh malloc'd buffer owned by the caller
 * (`holo_objref_result_clear`); mutating it never changes the registry.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLO_OBJREF_REF_FORMAT "holo.object-ref.v1"
#define HOLO_OBJREF_REGISTRY_FORMAT "holo.object-registry.v1"
#define HOLO_OBJREF_REGISTRY_MARKER "HOLOOBJREG1"
#define HOLO_OBJREF_MANIFEST_FILE "registry.json"
#define HOLO_OBJREF_FORMAT_FILE "FORMAT"
#define HOLO_OBJREF_BLOB_CHUNK "blobs.chunk"
/* Fixed temporary names: a crash can leave these, but never a half manifest;
 * tests use them to inject a failing write target. */
#define HOLO_OBJREF_MANIFEST_TMP "registry.json.tmp"
#define HOLO_OBJREF_CHUNK_TMP "blobs.chunk.tmp"

/* ------------------------------------------------------------------------- */
/* Outcomes (K1 §3.3 / §11.2)                                                */
/* ------------------------------------------------------------------------- */
typedef enum {
    HOLO_OBJREF_OUTCOME_OK = 0,
    HOLO_OBJREF_OUTCOME_DEGRADED = 1,
    HOLO_OBJREF_OUTCOME_UNAVAILABLE = 2,
    HOLO_OBJREF_OUTCOME_PARTIAL = 3,
    HOLO_OBJREF_OUTCOME_REJECTED = 4
} HoloObjRefOutcome;

/* ------------------------------------------------------------------------- */
/* Error codes                                                               */
/*                                                                           */
/* Values after OK and before the module block are the K1 §11.1 table in    */
/* table order; their names are the stable contract.  Module-level codes     */
/* follow and are NOT K1 codes.                                              */
/* ------------------------------------------------------------------------- */
typedef enum {
    HOLO_OBJREF_OK = 0,
    /* ---- K1 §11.1, table order ---- */
    HOLO_OBJREF_ERR_REF_FORMAT_INVALID = 1,
    HOLO_OBJREF_ERR_UNKNOWN_REF_VERSION = 2,
    HOLO_OBJREF_ERR_REF_FIELD_REQUIRED = 3,
    HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN = 4,
    HOLO_OBJREF_ERR_REF_TYPE_INVALID = 5,
    HOLO_OBJREF_ERR_REPO_ID_INVALID = 6,
    HOLO_OBJREF_ERR_OBJECT_ID_INVALID = 7,
    HOLO_OBJREF_ERR_PATH_NOT_IDENTITY = 8,
    HOLO_OBJREF_ERR_URL_NOT_IDENTITY = 9,
    HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY = 10,
    HOLO_OBJREF_ERR_PART_NOT_IDENTITY = 11,
    HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY = 12,
    HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN = 13,
    HOLO_OBJREF_ERR_VERSION_KIND_FORBIDDEN = 14,
    HOLO_OBJREF_ERR_GENERATION_ID_INVALID = 15,
    HOLO_OBJREF_ERR_SNAPSHOT_ID_INVALID = 16,
    HOLO_OBJREF_ERR_FACET_ROLE_UNSUPPORTED = 17,
    HOLO_OBJREF_ERR_FACET_MEDIA_MISMATCH = 18,
    HOLO_OBJREF_ERR_SELECTOR_KIND_UNSUPPORTED = 19,
    HOLO_OBJREF_ERR_SELECTOR_NOT_ALLOWED_FOR_FACET = 20,
    HOLO_OBJREF_ERR_REPO_UNKNOWN = 21,
    HOLO_OBJREF_ERR_REPO_NOT_MOUNTED = 22,
    HOLO_OBJREF_ERR_EXTERNAL_REPO_OFFLINE = 23,
    HOLO_OBJREF_ERR_VERSION_NOT_FOUND = 24,
    HOLO_OBJREF_ERR_VERSION_NOT_RETAINED = 25,
    HOLO_OBJREF_ERR_UNIT_UNKNOWN = 26,
    HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT = 27,
    HOLO_OBJREF_ERR_OBJECT_NOT_FOUND = 28,
    HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION = 29,
    HOLO_OBJREF_ERR_FACET_NOT_FOUND = 30,
    HOLO_OBJREF_ERR_FACET_REQUIRED = 31,
    HOLO_OBJREF_ERR_BYTE_RANGE_INVALID = 32,
    HOLO_OBJREF_ERR_BYTE_RANGE_OUT_OF_BOUNDS = 33,
    HOLO_OBJREF_ERR_BYTE_RANGE_OUTSIDE_OBJECT = 34,
    HOLO_OBJREF_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY = 35,
    HOLO_OBJREF_ERR_INVALID_UTF8 = 36,
    HOLO_OBJREF_ERR_DIGEST_FORMAT_INVALID = 37,
    HOLO_OBJREF_ERR_DIGEST_MISMATCH = 38,
    HOLO_OBJREF_ERR_RECT_INVALID = 39,
    HOLO_OBJREF_ERR_RECT_OUT_OF_BOUNDS = 40,
    HOLO_OBJREF_ERR_COORDINATE_SPACE_INVALID = 41,
    HOLO_OBJREF_ERR_PRECISION_REQUIRED = 42,
    HOLO_OBJREF_ERR_PRECISION_NOT_AVAILABLE = 43,
    HOLO_OBJREF_ERR_PRECISION_CLAIM_VIOLATION = 44,
    HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT = 45,
    HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE = 46,
    HOLO_OBJREF_ERR_REQUIRED_DEPENDENCY_MISSING = 47,
    HOLO_OBJREF_ERR_DEPENDENCY_UNKNOWN = 48,
    HOLO_OBJREF_ERR_REFERENCE_CYCLE = 49,
    HOLO_OBJREF_ERR_REFERENCE_UNKNOWN = 50,
    HOLO_OBJREF_ERR_DEPTH_BUDGET_EXCEEDED = 51,
    HOLO_OBJREF_ERR_PROVENANCE_TARGET_UNKNOWN = 52,
    HOLO_OBJREF_ERR_PROVENANCE_FOLLOW_FORBIDDEN = 53,
    HOLO_OBJREF_ERR_REFERENCE_SET_UNCERTAIN = 54,
    HOLO_OBJREF_ERR_SNAPSHOT_PROTECTED = 55,
    HOLO_OBJREF_ERR_READER_LEASE_ACTIVE = 56,
    HOLO_OBJREF_ERR_WRITER_LOCKED = 57,
    HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED = 58,
    HOLO_OBJREF_ERR_SNAPSHOT_INCOMPLETE = 59,
    HOLO_OBJREF_ERR_INCOMPLETE_DERIVATION_RECORD = 60,
    HOLO_OBJREF_ERR_DERIVATION_CONFLICT = 61,
    HOLO_OBJREF_ERR_AUTO_TRIGGER_FORBIDDEN = 62,
    HOLO_OBJREF_ERR_ORCHESTRATION_FORBIDDEN = 63,
    HOLO_OBJREF_ERR_PLUGIN_NOT_INSTALLED = 64,
    /* ---- module-level codes (NOT K1 codes) ---- */
    HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN = 100, /* unknown FORMAT marker or manifest format */
    HOLO_OBJREF_ERR_REGISTRY_CORRUPT = 101,        /* malformed/inconsistent registry files */
    HOLO_OBJREF_ERR_IO = 102,                      /* filesystem error before a K1 write verdict */
    HOLO_OBJREF_ERR_INVALID_ARGUMENT = 103,        /* bad registration argument (NULL, too long, ...) */
    HOLO_OBJREF_ERR_REGISTRATION_CONFLICT = 104,   /* conflicting re-registration of same key */
    HOLO_OBJREF_ERR_NOT_FOUND = 105,               /* registry/object/annotation lookup miss */
    HOLO_OBJREF_ERR_OUT_OF_MEMORY = 106,
    HOLO_OBJREF_ERR_UNSUPPORTED_PHASE = 107        /* reserved for A03/A04/A05 surface */
} HoloObjRefError;

/* K1 machine-readable name ("DIGEST_MISMATCH", ...) or module name
 * ("REGISTRY_CORRUPT", ...); never NULL. */
const char *holo_objref_error_name(HoloObjRefError error);

/* Outcome class implied by an error (K1 §3.3): OK for HOLO_OBJREF_OK,
 * UNAVAILABLE for the K1 unavailable reasons, REJECTED otherwise. */
HoloObjRefOutcome holo_objref_error_outcome(HoloObjRefError error);
const char *holo_objref_outcome_name(HoloObjRefOutcome outcome);

/* Default media for a K1 facet role, or NULL when the role is not v1. */
const char *holo_objref_role_media(const char *role);

/* ------------------------------------------------------------------------- */
/* Opaque registry handle                                                    */
/* ------------------------------------------------------------------------- */
typedef struct HoloObjRefRegistry HoloObjRefRegistry;

/*
 * Opens (or, with `create` != 0, initialises) a registry directory.
 *
 * `create` only initialises when the directory has neither FORMAT nor
 * registry.json; it never resets an existing registry.  An existing dir with
 * FORMAT but no manifest is corrupt.  FORMAT "HOLOOBJREG1" (trailing CR/LF
 * tolerated) and manifest `"format":"holo.object-registry.v1"` are required;
 * anything else is HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN and is never read
 * as v1.  On open every manifest blob is checked against blobs.chunk; missing
 * or corrupt content is HOLO_OBJREF_ERR_REGISTRY_CORRUPT.
 *
 * `*out` is set only on success.  `error` may be NULL.
 */
HoloObjRefError holo_objref_open(const char *dir, int create,
                                 HoloObjRefRegistry **out, char *error,
                                 size_t error_len);

/* Frees the handle; does not write.  NULL is accepted. */
void holo_objref_close(HoloObjRefRegistry *reg);

/* ------------------------------------------------------------------------- */
/* Registration specs                                                        */
/* ------------------------------------------------------------------------- */

typedef struct HoloObjRefRepoSpec {
    const char *repo;     /* required; ^[a-z0-9][a-z0-9._-]{0,63}$ */
    const char *kind;     /* "local" | "external"; NULL => "local" */
    const char *status;   /* "mounted" | "unmounted" | "offline";
                           * NULL => "mounted" (for local) / "offline" (external) */
    const char *mounted;  /* snapshot id used by generation pins, or NULL */
    const char *current;  /* informational only; never used for resolution */
    const char *fallback; /* informational only; never used for resolution */
} HoloObjRefRepoSpec;

typedef struct HoloObjRefUnitSpec {
    const char *unit;       /* ^[a-z0-9][a-z0-9._-]{0,63}$ */
    const char *generation; /* ^gen-[0-9]{4,}$ */
} HoloObjRefUnitSpec;

typedef struct HoloObjRefSourcePin {
    const char *source; /* logical-space source name, e.g. "pages" */
    const char *sha256; /* 64 lowercase hex expected for that space */
} HoloObjRefSourcePin;

typedef struct HoloObjRefSnapshotSpec {
    const char *repo;
    const char *id;        /* snapshot id; mutable tokens rejected */
    const char *status;    /* "committed" (default) | "reclaimed" */
    const char *retention; /* "page-preserving" (default) | "text-only" | other
                            * declared variant token; "text-only" is the only
                            * value that makes image facets text-only */
    const HoloObjRefUnitSpec *units;
    size_t unit_count;
    const HoloObjRefSourcePin *pins;
    size_t pin_count;
} HoloObjRefSnapshotSpec;

/*
 * One facet representation in one content version.
 *
 * Text roles (`ocr-text`, `text-file`, `note`):
 *   - `content` is the representation bytes.  `text-file` with a shared
 *     `space` may pass content == NULL; the content then is the whole space
 *     (its digest equals the space digest).  For `ocr-text` with a shared
 *     `space`, `has_span`/`span_*` are required and bound the region in the
 *     space.  `note` (or any text facet with space == NULL) is its own logical
 *     space; its span defaults to [0, content_len).
 *   - `space` names a logical byte space source ("pages", ...); NULL/"" makes
 *     the facet content its own space.  The space key is
 *     (repo, object unit, source, generation).  When `space_bytes` is given
 *     the space is registered in the same atomic commit if absent, or must
 *     match the existing space digest.  When it is absent the space must
 *     already exist.
 *   - `page`/`doc`/`region`/`has_line_offset`+`line_offset` are the object's
 *     own logical mapping; they are optional and are reported by resolve.
 *     They are meaningful for `ocr-text` / `region-image` / `page-image`; a
 *     `text-file` selector range is mapped from the unique registered mapped
 *     row that contains `start` on the same space (A01 §5.2 row ownership; its
 *     own mapping fields, if any, win).  If no registered mapped row contains
 *     `start`, the range is rejected with SNAPSHOT_CORRUPT rather than
 *     returning OK without a mapping.  A whole-file read (no selector) needs
 *     no page mapping.
 *   - Text representations and shared logical spaces must be non-empty: K1
 *     v1 spans are `start < end`, so an empty file/note has no selectable
 *     span.  Zero-byte text content or a zero-byte shared space is rejected
 *     at registration with HOLO_OBJREF_ERR_INVALID_ARGUMENT.
 * Image roles (`region-image`, `page-image`, `enhanced-image`):
 *   - `content` is the RGB888 bytes; NULL (or content_len 0) registers the
 *     facet as declared-but-unavailable for this version, which resolves to
 *     IMAGE_TEXT_ONLY_VARIANT on a text-only snapshot and
 *     IMAGE_MISSING_PAGE_IMAGE otherwise.  `width`/`height` are the pixel
 *     dimensions of these bytes: required for `page-image` with content
 *     (content_len must be width*height*3); for `region-image` /
 *     `enhanced-image` they are optional but, when both are non-zero, must
 *     match content_len.  A `rect-px` selector needs a `page-image` facet.
 *   - `precision` is the *available* precision (`block` default, `line`,
 *     `word`, `char`).  A request finer than available is rejected
 *     PRECISION_NOT_AVAILABLE.  The source-level precision claim check
 *     (PRECISION_CLAIM_VIOLATION) belongs to A03's region table.
 *   - `space`/`space_bytes`/span/mapping fields are ignored for image roles.
 *
 * The struct must be zero-initialised before optional fields are set.
 */
typedef struct HoloObjRefFacetSpec {
    const char *role; /* required; one of the six K1 roles */
    const unsigned char *content;
    size_t content_len;
    const char *space; /* optional logical-space source name */
    const unsigned char *space_bytes; /* optional: register/verify the space */
    size_t space_len;
    int has_span;
    long long span_start;
    long long span_end;
    long long width;
    long long height;
    const char *precision;
    long long page; /* 0 => no page mapping */
    const char *doc;
    const char *region;
    int has_line_offset;
    long long line_offset;
} HoloObjRefFacetSpec;

/*
 * Registers one object version (one generation of one unit, or the single
 * version of a unitless object) with one or more facets.  Calling it again for
 * the same object with another generation adds that version; the object keeps
 * one stable identity across versions.  `introduced` (optional) lists the
 * snapshots in which the object exists explicitly; when it is omitted the
 * base-object rule applies: the object exists in a snapshot iff the snapshot
 * maps the object's unit to a generation for which a binding exists (unitless
 * objects exist in every snapshot of the repo).  Promoted nodes always carry
 * an explicit `introduced` list.
 *
 * Explicit membership is validated strictly (K1 §4.1/§4.3):
 *   - for an object with a unit, every listed snapshot must map that unit to
 *     the generation being registered (the call creates bindings for that
 *     generation), so "member without a representation" can never be
 *     committed; a snapshot that omits the unit or maps it to another
 *     generation is rejected INVALID_ARGUMENT;
 *   - a base object whose membership is binding-derived (registered without
 *     an explicit list) cannot be switched to an explicit list by a later
 *     re-registration: that would silently narrow membership and break old
 *     references, so it is rejected INVALID_ARGUMENT.  An object registered
 *     with an explicit list may extend it by re-registration or
 *     holo_objref_add_introduced (same validation).
 *
 * All of this call is atomic: content blobs, any newly registered space, the
 * object, its facet declarations and the version bindings become visible
 * together, or nothing does.  Repeating an identical registration is a no-op
 * (success, manifest bytes unchanged); a registration that would change an
 * already-published object+facet+generation representation, kind, unit or
 * default facet is rejected with HOLO_OBJREF_ERR_REGISTRATION_CONFLICT.
 */
typedef struct HoloObjRefObjectSpec {
    const char *repo;
    const char *object;
    const char *kind;       /* required, ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ */
    const char *unit;       /* NULL for repo-level/unitless objects */
    const char *generation; /* required when unit != NULL; must be NULL otherwise */
    const char *default_facet; /* optional role; NULL => none (single facet is implicit) */
    const HoloObjRefFacetSpec *facets;
    size_t facet_count; /* 1..8 */
    const char *const *introduced; /* optional explicit snapshot membership */
    size_t introduced_count;
} HoloObjRefObjectSpec;

/*
 * Promotes an existing facet to a new annotatable/referenceable node
 * (K1 §4.3).
 *
 * The new object is created in the version of `from_snapshot`: it copies the
 * source facet's binding (content digest, logical space, span, page mapping,
 * image geometry/precision) without copying bytes (the same content blob is
 * reused) and without changing the source object, facet or digest.  The new
 * node's default facet is the source facet; `kind` defaults to "ocr-node".
 * `introduced` defaults to {from_snapshot}; entries are checked to contain the
 * source unit at the same generation so membership is never vacuous.  A
 * `promoted_from` provenance edge records {repo, source object, source facet,
 * snapshot} plus the K1 §7.1 pin and metadata: the source content digest at
 * that snapshot (`to_content_sha256`, always computed), and the optional
 * caller-supplied `operation_ref`, `recorded_at` and `recorded_by` (operator).
 * A02 does not invent clock/operator values: absent fields are stored as
 * absent; if a later identical promotion supplies one that was absent it is
 * filled in, while a conflicting value is REGISTRATION_CONFLICT.  The source
 * reference keeps resolving exactly as before and the node is independently
 * referenceable (same logical space/span, so byte-range selectors agree).
 * Repeating the identical promotion is a no-op.
 */
typedef struct HoloObjRefPromoteSpec {
    const char *repo;
    const char *source_object;
    const char *source_facet;
    const char *from_snapshot;
    const char *new_object;
    const char *kind; /* optional; NULL => "ocr-node" */
    const char *const *introduced;
    size_t introduced_count;
    /* Optional provenance metadata (K1 §7.1); NULL/"" => not supplied. */
    const char *operation_ref; /* <= 127 bytes, valid UTF-8 */
    const char *recorded_at;   /* <= 63 bytes, valid UTF-8, caller's time form */
    const char *recorded_by;   /* <= 63 bytes, valid UTF-8, operator */
} HoloObjRefPromoteSpec;

/* ------------------------------------------------------------------------- */
/* Resolution                                                                */
/* ------------------------------------------------------------------------- */

/*
 * Result of resolving one reference.  Zero-initialise (or clear) before use.
 * `selected` is a malloc'd buffer of the selected bytes (the full facet
 * content when there is no selector) with one trailing NUL; `selected_len`
 * excludes that NUL.  It is always NUL-terminated even for binary image
 * slices.  Call holo_objref_result_clear() when done.
 */
typedef struct HoloObjRefResult {
    HoloObjRefOutcome outcome; /* ok | unavailable | rejected */
    HoloObjRefError error;     /* HOLO_OBJREF_OK when outcome == ok */
    char error_name[40];
    char error_detail[256];

    /* Identity/mapping fields hold K1 maximum lengths + NUL (see Limits). */
    char repo[65];
    char object[129];
    char facet[32];
    char unit[65];
    char resolved_snapshot[129];
    char resolved_generation[128];

    char content_sha256[65]; /* whole facet content */
    char selected_sha256[65]; /* selected bytes (== content when no selector) */
    unsigned char *selected;
    size_t selected_len;

    int has_selector_range; /* utf8-bytes selector present */
    long long selected_start;
    long long selected_end;

    int has_logical_span; /* logical byte span of the object in its space */
    long long span_start;
    long long span_end;
    int has_logical_space;
    char logical_space[192]; /* shared: source name ("pages");
                              * self: "self:<object>/<facet>" */

    int has_mapping; /* page/doc/region/line_offset derived or registered */
    long long page;  /* 0 when none */
    char doc[64];
    char region[128];
    int has_line_offset;
    long long line_offset;

    int has_rect; /* rect-px selector present */
    long long rect_x;
    long long rect_y;
    long long rect_w;
    long long rect_h;
    char precision[16]; /* requested precision for rect-px, else available */
    long long image_width;  /* facet content pixel dims (page dims for page-image) */
    long long image_height;

    int promoted; /* 1 when the resolved object is a promoted node */
    char promoted_repo[65];
    char promoted_object[129];
    char promoted_facet[32];
    char promoted_snapshot[129]; /* snapshot in which the promotion happened */
} HoloObjRefResult;

/*
 * Validates and resolves a `holo.object-ref.v1` JSON object against the
 * registry.  Validation follows K1 §3.2: structure and identity guards
 * (format -> required/types -> identity forbidden forms/patterns -> unknown
 * fields -> facet/selector/check) happen before any lookup; then repo
 * availability, version pin, object/version, facet, representation/content,
 * selector bounds/UTF-8/crop, and finally the `check.content_sha256` pin.
 *
 * On rejection/unavailability the return value is the K1 code, result->error/
 * outcome/error_name are set, and no selected bytes are returned.  On success
 * the return value is HOLO_OBJREF_OK and result->outcome is ok.
 *
 * `error` may be NULL; result must not be NULL.
 */
HoloObjRefError holo_objref_resolve(const HoloObjRefRegistry *reg,
                                    const char *ref_json,
                                    HoloObjRefResult *result, char *error,
                                    size_t error_len);

/* Releases result->selected and zeroes the struct.  Safe on zeroed input. */
void holo_objref_result_clear(HoloObjRefResult *result);

/* ------------------------------------------------------------------------- */
/* Registration / mutation API                                               */
/* ------------------------------------------------------------------------- */

/* Adds a repo.  Repeating identical settings is a no-op. */
HoloObjRefError holo_objref_add_repo(HoloObjRefRegistry *reg,
                                     const HoloObjRefRepoSpec *spec,
                                     char *error, size_t error_len);

/* Sets the mounted snapshot used by generation pins (never by snapshot pins).
 * The snapshot must exist in `repo` and be committed.  Idempotent. */
HoloObjRefError holo_objref_mount(HoloObjRefRegistry *reg, const char *repo,
                                  const char *snapshot, char *error,
                                  size_t error_len);

/* Adds a snapshot record (repo must exist).  `status` "reclaimed" makes
 * references to it VERSION_NOT_RETAINED.  Idempotent. */
HoloObjRefError holo_objref_add_snapshot(HoloObjRefRegistry *reg,
                                         const HoloObjRefSnapshotSpec *spec,
                                         char *error, size_t error_len);

/* Registers a logical byte space without an object (objects may also bring
 * their space along via facet `space_bytes`).  Idempotent for identical
 * bytes; different bytes for the same (repo, unit, source, generation) are a
 * conflict. */
HoloObjRefError holo_objref_put_space(HoloObjRefRegistry *reg, const char *repo,
                                      const char *unit, const char *source,
                                      const char *generation,
                                      const unsigned char *bytes, size_t len,
                                      char *error, size_t error_len);

/* Registers an object version with its facets and content (see spec docs). */
HoloObjRefError holo_objref_register_object(HoloObjRefRegistry *reg,
                                            const HoloObjRefObjectSpec *spec,
                                            char *error, size_t error_len);

/* Promotes a facet to a new node; see HoloObjRefPromoteSpec. */
HoloObjRefError holo_objref_promote(HoloObjRefRegistry *reg,
                                    const HoloObjRefPromoteSpec *spec,
                                    char *error, size_t error_len);

/* Adds an explicit snapshot membership for an existing object (e.g. a later
 * snapshot that contains a promoted node).  For objects with a unit the
 * snapshot must map that unit to a generation with a binding for the object.
 * A promoted node, or a base object that was registered with an explicit
 * `introduced` list, gains the snapshot; a base object whose membership is
 * binding-derived (no explicit `introduced` at registration) is rejected with
 * INVALID_ARGUMENT, because adding one snapshot would silently narrow its
 * membership instead of extending a list. */
HoloObjRefError holo_objref_add_introduced(HoloObjRefRegistry *reg,
                                           const char *repo,
                                           const char *object,
                                           const char *snapshot, char *error,
                                           size_t error_len);

/*
 * Object annotations (K1 §4.3: annotations hang on the node and never change
 * the source facet's bytes or digest).  `key` matches
 * ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ (up to 64 bytes) and `value` is UTF-8 of
 * at most 1023 bytes (no NUL).  `value == NULL` removes the key.  Idempotent;
 * a value change replaces the key's value.  Allowed on any registered object
 * (K1 does not restrict annotations to promoted nodes; base objects and
 * promoted nodes use the same per-object key/value map, at most 8 keys).
 */
HoloObjRefError holo_objref_annotation_set(HoloObjRefRegistry *reg,
                                           const char *repo,
                                           const char *object,
                                           const char *key,
                                           const char *value, char *error,
                                           size_t error_len);

/* Number of annotations on an object; 0 when none or when object/repo is
 * unknown.  */
size_t holo_objref_annotation_count(const HoloObjRefRegistry *reg,
                                    const char *repo, const char *object);

/* Returns the key/value at `index` (pointers owned by the registry, valid
 * until the next mutating call) or NULL when out of range. */
const char *holo_objref_annotation_key(const HoloObjRefRegistry *reg,
                                       const char *repo, const char *object,
                                       size_t index);
const char *holo_objref_annotation_value(const HoloObjRefRegistry *reg,
                                         const char *repo, const char *object,
                                         size_t index);

/* ------------------------------------------------------------------------- */
/* Index entries and logical-hit dedup (K1 §4.4)                             */
/* ------------------------------------------------------------------------- */

/*
 * An index entry is a derived search hit.  `entry_id` identifies the entry
 * (^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$, up to 64 bytes); `route` is "facet" or
 * "node"; `ref_json` must resolve ok and have a logical byte space (text
 * facets); `needle` is the search term (non-empty valid UTF-8, <= 255 bytes)
 * and MUST occur in the bytes this entry selects - the selector range when
 * present, else the whole facet content - otherwise index_add rejects it
 * INVALID_ARGUMENT (a logical hit must be a real hit).  The logical-hit range
 * is the utf8-bytes selector range, or the facet's whole logical span when no
 * selector is given.  A stored entry is never rewritten; open() re-validates
 * that its target (repo/object/facet/snapshot/version/span/space key) still
 * resolves, and treats ghost or dangling entries as REGISTRY_CORRUPT (K1
 * §4.4/§10.3).
 *
 * Logical hit identity = (repo, resolved snapshot, unit, space key, start,
 * end, needle).  Two entries with the same key collapse into one hit; the
 * canonical entry is the facet-route entry (first by registration if several),
 * otherwise the first entry; every other entry becomes an alias.  Entries at
 * different positions never collapse, even when content digests are equal
 * (e.g. p03r02 vs p07r01); different needles never collapse.
 */
typedef struct HoloObjRefIndexSpec {
    const char *entry_id; /* ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ */
    const char *route;    /* "facet" | "node" */
    const char *ref_json; /* resolvable holo.object-ref.v1 JSON */
    const char *needle;   /* UTF-8 search term */
} HoloObjRefIndexSpec;

/* Adds an index entry.  The reference is resolved now; an unresolvable ref
 * returns its K1 error and stores nothing.  Same entry_id + same entry is
 * idempotent; different entry_id content is HOLO_OBJREF_ERR_REGISTRATION_CONFLICT. */
HoloObjRefError holo_objref_index_add(HoloObjRefRegistry *reg,
                                      const HoloObjRefIndexSpec *spec,
                                      char *error, size_t error_len);

typedef struct HoloObjRefHit {
    char entry_id[65]; /* canonical entry */
    char route[16];
    char repo[65];
    char object[129];
    char facet[32];
    char needle[256];
    char resolved_snapshot[129];
    char unit[65];
    char space_key[192];
    long long start;
    long long end;
    size_t alias_count;
} HoloObjRefHit;

typedef struct HoloObjRefAlias {
    char entry_id[65];
    char route[16];
    char repo[65];
    char object[129];
    char facet[32];
    char outcome[16]; /* "ok": open() validates every entry's target */
    int resolvable;
} HoloObjRefAlias;

/*
 * Queries logical hits.  `needle == NULL` selects all needles; otherwise only
 * hits whose needle equals `needle`.  Hits are sorted by
 * (repo, resolved snapshot, unit, space key, start, end, needle).  Writes up
 * to `cap` hits to `out` and stores the total in `*total` (cap == 0 / out ==
 * NULL is a count query).  Aliases for a hit are fetched by its canonical
 * `entry_id` with holo_objref_index_aliases().
 */
HoloObjRefError holo_objref_index_query(const HoloObjRefRegistry *reg,
                                        const char *needle, HoloObjRefHit *out,
                                        size_t cap, size_t *total);

/* Fills aliases of the logical hit whose canonical entry is
 * `canonical_entry_id` (registration order, canonical excluded); `*total`
 * receives the alias count.  Returns NOT_FOUND when the id is unknown or is
 * not a canonical entry. */
HoloObjRefError holo_objref_index_aliases(const HoloObjRefRegistry *reg,
                                          const char *canonical_entry_id,
                                          HoloObjRefAlias *out, size_t cap,
                                          size_t *total);

/* ------------------------------------------------------------------------- */
/* Introspection (read-only)                                                 */
/* ------------------------------------------------------------------------- */

typedef struct HoloObjRefStats {
    size_t repos;
    size_t snapshots;
    size_t spaces;
    size_t objects;
    size_t bindings;
    size_t blobs;       /* distinct content digests in the blob table */
    size_t provenance;  /* promoted_from edges recorded by A02 */
    size_t index_entries;
    size_t annotations;
} HoloObjRefStats;

HoloObjRefError holo_objref_stats(const HoloObjRefRegistry *reg,
                                  HoloObjRefStats *out);

typedef struct HoloObjRefBlobInfo {
    char sha256[65];
    long long bytes;
    int stored_copies; /* always 1: content is content-addressed and deduped */
    int binding_count; /* facet bindings referencing this digest */
    int space_count;   /* logical spaces referencing this digest */
    int object_count;  /* distinct (repo, object) among referencing bindings */
} HoloObjRefBlobInfo;

size_t holo_objref_blob_count(const HoloObjRefRegistry *reg);

/* Looks up a digest in the blob table; NOT_FOUND when absent. */
HoloObjRefError holo_objref_blob_info(const HoloObjRefRegistry *reg,
                                      const char *sha256,
                                      HoloObjRefBlobInfo *out);

typedef struct HoloObjRefPromotedFrom {
    int present; /* 1 when the object is a promoted node */
    char repo[65];
    char object[129];
    char facet[32];
    char snapshot[129]; /* promotion snapshot */
} HoloObjRefPromotedFrom;

/* Reports the promoted_from record of an object.  Unknown repo/object ->
 * REPO_UNKNOWN / OBJECT_NOT_FOUND; a non-promoted object succeeds with
 * present == 0. */
HoloObjRefError holo_objref_promoted_from(const HoloObjRefRegistry *reg,
                                          const char *repo, const char *object,
                                          HoloObjRefPromotedFrom *out);

typedef struct HoloObjRefProvenanceEdge {
    char kind[16]; /* "promoted_from" (A02 only writes this kind) */
    char from_repo[65];
    char from_object[129];
    char from_facet[32];
    char to_repo[65];
    char to_object[129];
    char to_facet[32];
    char snapshot[129];
    char to_content_sha256[65]; /* K1 §7.1: source content digest at `snapshot` */
    char operation_ref[128];    /* optional K1 §7.1 operation reference */
    char recorded_at[64];       /* optional caller-supplied record time */
    char recorded_by[64];       /* optional caller-supplied operator */
} HoloObjRefProvenanceEdge;

size_t holo_objref_provenance_count(const HoloObjRefRegistry *reg);

/* Returns provenance edge `index`; NOT_FOUND when out of range. */
HoloObjRefError holo_objref_provenance_get(const HoloObjRefRegistry *reg,
                                           size_t index,
                                           HoloObjRefProvenanceEdge *out);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_OBJECT_REFS_H */
