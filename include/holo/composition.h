#ifndef HOLO_COMPOSITION_H
#define HOLO_COMPOSITION_H

/*
 * holo-composition: ordered compositions, recursive split / deep-chain
 * continuation and provenance tracing (M4.1 / card A04) on top of the K1
 * contract `holo.object-ref.v1` (holotheca-spec docs/object-refs-v1.md) and
 * the A02 object registry (`holo/object_refs.h`).
 *
 * A04 does not invent a second object or content identity.  Every item in a
 * composition is a K1 reference resolved against an A02 registry; content
 * bytes, facets, versions and `promoted_from` edges stay owned by A02.  What
 * A04 adds is a *composition document* (ordered references plus local notes
 * and read-dependency declarations) and the graph operations over it:
 *
 *   - ordered composition: an ordered list of items.  Each item references
 *     exactly one stable object/facet/content (a `holo.object-ref.v1` object)
 *     or a named child composition.  The same object may appear any number of
 *     times; every occurrence keeps its own order, local note and read
 *     dependencies.  Notes are local to the composition item and never change
 *     source bytes, source digests, A02 registry files or source versions.
 *     Reordering or replacing a composition never rewrites a source object or
 *     its digest (the registry/blobs are read-only during evaluation).
 *   - structural children: a reference item may carry inline `children` (so a
 *     document item can split into page items, a page into region/image items,
 *     a region into text/image items, arbitrary depth), and any item may point
 *     at a named child composition.  Named child compositions are the only
 *     way to express structural cycles; a cycle is reached at evaluation time
 *     and is reported as REFERENCE_CYCLE, never followed forever.
 *   - read dependencies: a composition store declares dependency records
 *     (`dep_id`, kind, repo/unit/generation/source metadata, and a fixed
 *     `anchor_ref`).  An item lists required dependencies in `reads` and
 *     optional ones in `optional_reads`.  A dependency is available iff its
 *     fixed anchor reference resolves in the A02 registry (external offline ->
 *     EXTERNAL_REPO_OFFLINE; missing page image -> IMAGE_MISSING_PAGE_IMAGE;
 *     text-only snapshot -> IMAGE_TEXT_ONLY_VARIANT; a missing/unknown anchor
 *     target -> REQUIRED_DEPENDENCY_MISSING).  Required dependencies gate the
 *     item; optional dependencies only produce `missing_optional` entries.
 *     Provenance/source pins are kept separate from read dependencies: an
 *     offline source repository does not make locally stored bytes
 *     unreadable, and the external item is reported unavailable while local
 *     items and the local note are still readable (`partial`).
 *   - fixed sources: every item keeps its pinned reference (repo, object,
 *     facet, snapshot/generation) and an optional `pinned_sha256` compared
 *     against the selected bytes digest; a resolved item reports resolved
 *     snapshot/generation, content digest, selected digest, and the A02
 *     `promoted_from` edge when the target is a promoted node.  Evaluation
 *     never follows CURRENT/latest and never re-points a pin.
 *   - recursive traversal with caller budgets: iterative DFS over the
 *     structural graph (composition nodes and reference nodes) producing
 *     occurrences in deterministic pre-order.  Every reference occurrence is
 *     reported (position, order, note), including repeated references; each
 *     structural node's children are expanded at most once per traversal
 *     session (a repeated reach is marked `duplicate`, its subtree is not
 *     re-expanded).  A target already on the current DFS stack is a back-edge
 *     -> REFERENCE_CYCLE with the cycle path and a back-edge occurrence.
 *     Hard caller budgets follow K1 §7.3 (N69/N96): `max_depth` (edges from
 *     the start node; start is depth 0) and optional `max_nodes` (node visits
 *     including duplicate arrivals); exceeding either is DEPTH_BUDGET_EXCEEDED
 *     and is never reported as a completed traversal.  A separate per-call
 *     page budget (`page_nodes`, `page_bytes`) makes traversal resumable:
 *     when a page fills, the result is `complete=0`, `has_more=1` with an
 *     opaque `next_cursor`; feeding that exact cursor back continues where
 *     the previous call stopped (no omission, no re-emission) while the
 *     cursor is unaltered and the store/request are unchanged.  A cursor
 *     (HCUR3) is authenticated with HMAC-SHA256 under a random per-store key
 *     kept in `<store>/cursor.key` (see the storage section below): any edit,
 *     truncation, appended data, public-hash or wrong-key re-signature, a
 *     missing/malformed key, or a legacy HCUR1/HCUR2 token -> CURSOR_INVALID.
 *     Format, length caps and the tag are checked in constant time before any
 *     field is parsed.  The cursor is bound to the resolved absolute store
 *     directory, to the exact manifest bytes (content digest) and to the store
 *     generation, and to the same start and hard budgets
 *     (max_depth/max_nodes); a mutated store (including a put across
 *     close/open, where the in-memory generation restarts), a cursor issued
 *     for another store directory, or a mismatched request -> CURSOR_INVALID.
 *     Page sizes (page_nodes/page_bytes) may differ between pages of one
 *     traversal.  An unchanged store reopened keeps a cursor valid when the
 *     cursor was issued by the current open (generation 1 after a reopen); a
 *     cursor issued after puts in an earlier session carries g>1 and is
 *     rejected on reopen (the in-memory generation restarts at 1) even when
 *     the store bytes are unchanged - restart that traversal.  Behind
 *     the tag, parse_cursor additionally requires the stack/next_child state
 *     to be a prefix of the store's deterministic DFS with exactly matching
 *     `expanded` and `visits`, and rejects done=1, a duplicate start frame,
 *     depth/max_nodes overruns and malformed keys.  That check bounds a
 *     key holder to *genuinely reachable DFS prefix states*; it does NOT
 *     establish that the state is the continuation of what the caller has
 *     already received.  A caller holding `cursor.key` (or able to read the
 *     store directory) can therefore re-sign any reachable prefix state:
 *     replaying an *earlier* page boundary re-emits already delivered
 *     occurrences, while re-signing a *later* page boundary or a
 *     near-completion state (a real page-2/page-3 cursor, a mid-page state,
 *     or a state with all but the last item processed) is accepted and can
 *     silently omit items the caller has not yet received, still ending with
 *     `complete=1`.  The HMAC only stops callers who cannot read or modify
 *     the store directory (including cursor.key); a key holder is inside the
 *     store trust domain and its cursors are not a page-order or omission
 *     integrity token.  A05 must enforce its own session/page-order
 *     constraints if it needs to prevent forward jumps.  `CURSOR_INVALID`
 *     therefore guarantees only: no usable key, a tampered/wrong-key/legacy
 *     token, a failed store/request binding, or an internally inconsistent
 *     (not DFS-prefix-reachable) state - never "the caller has already seen
 *     every earlier occurrence".  A cursor is not issued when the store has
 *     no usable cursor.key: a legacy keyless store still supports
 *     open/compose/reorder/traverse, but pagination (or a supplied cursor) is
 *     CURSOR_INVALID.
 *     Performance note: the prefix replay resolves each frame's children
 *     with a linear scan over the store's compositions and scans the
 *     expanded/visits sets, so one resume costs about
 *     O(prefix length x number of compositions); with `page_nodes=1` the
 *     cumulative cost over many pages is superlinear.  Review measured
 *     ~9.7 s for a 1000-node chain (~89.2 s for 2000 nodes) and ~3.7 s for a
 *     900-leaf wide graph, all with `page_nodes=1`; correctness is
 *     unaffected, and larger pages amortize the replay.  The 4 MiB / 4096
 *     frames / 8192 expanded caps bound one cursor, not this replay cost.
 *   - provenance trace: provenance edges (A02 `promoted_from` plus A04
 *     `derived_from`/`see_also` records in the store) are traced from a start
 *     reference.  Consistent with K1 §7.1, provenance edges are not evaluated
 *     recursively for content reads: a provenance cycle is marked
 *     (`provenance_cycle=1`) and does not block (`blocked=0`); unknown
 *     provenance targets are recorded and not followed.  `follow` fields and
 *     provenance targets must pin a fixed snapshot or generation: a
 *     `version.kind` other than `snapshot`/`generation` (including
 *     CURRENT/latest/fallback used as a kind, `*`, cursor, volume) is
 *     VERSION_KIND_FORBIDDEN (14); a mutable token (CURRENT/FALLBACK/latest/
 *     `*`, any case) in the id/generation field of a valid kind is a "follow"
 *     attempt and is PROVENANCE_FOLLOW_FORBIDDEN (53).  The same version rule
 *     is applied to the provenance_trace start reference; a malformed start
 *     returns the matching reference error, while a valid but unknown or
 *     unavailable start is a completed trace with readable=0.
 *
 * Independent storage format (does not modify the A02 registry directory):
 *
 *   <store>/FORMAT             "HOLOCOMP1\n"                       marker
 *   <store>/compositions.json  {"format":"holo.composition-store.v1", ...}
 *                              single atomic commit point
 *   <store>/cursor.key         64 lowercase hex + LF               cursor HMAC key
 *
 * `compositions.json` holds `dependencies`, `compositions` (ordered items)
 * and `provenance_edges`.  `FORMAT` + `format` are versioned; unknown markers
 * or versions are COMPOSITION_FORMAT_UNKNOWN and never read as v1.  Every
 * mutation is validate -> serialize -> write `compositions.json.tmp` ->
 * `holo_file_replace_atomic`; a failed put leaves the previous manifest
 * byte-identical (no half-written composition).  The file is deterministic
 * (insertion order, compact JSON, LF terminated, no BOM).  An existing store
 * is never reset by open(create=1).
 *
 * `cursor.key` holds 32 random bytes as 64 lowercase hex characters plus LF
 * (mode 0600 where POSIX permissions exist).  It is written once, atomically
 * (cursor.key.tmp -> cursor.key), when a brand-new store is created, before
 * FORMAT/compositions.json; a failed key write leaves the new store
 * uninitialised (no FORMAT/manifest; a directory created by open is removed,
 * a pre-existing directory keeps only what was already there).  Opening,
 * reading, composing, traversing, reordering or putting into an *existing*
 * store never creates, repairs or rotates cursor.key, even with create=1: a
 * store whose key is missing or malformed can still be read and written, but
 * cannot issue or accept a cursor.  Key generation uses /dev/urandom on
 * POSIX and BCryptGenRandom on Windows (loaded dynamically, no build change),
 * falling back to a documented SHA-256 mix of time/clock/pid/ASLR
 * addresses/a counter only when neither OS generator is available.
 *
 * Cursor threat model (key holder = fully trusted): the store directory,
 * including `cursor.key`, is the trust domain.  An attacker who can read or
 * modify the store directory (including cursor.key, FORMAT or
 * compositions.json) can derive the key or rewrite the store data and is
 * outside the cursor anti-forgery scope.  The keyed tag protects only a
 * caller that can supply or alter an opaque cursor string but cannot read
 * `cursor.key` (remote client, another process, a persisted cursor fed back
 * through an API/CLI/IPC boundary): edits, truncation, appended data,
 * public-hash or wrong-key re-signatures and legacy tokens are
 * CURSOR_INVALID.  It is not an integrity guard on page order against a key
 * holder.  With `cursor.key` one can re-sign any genuinely reachable DFS
 * prefix state: an earlier page boundary re-emits already delivered
 * occurrences; a later page boundary (a real page-2/page-3 cursor), a
 * mid-page state or a near-completion state skips items the caller has not
 * yet received and still returns `complete=1`.  The DFS-prefix invariants
 * reject internally inconsistent states (dropped frames, advanced
 * next_child, future `expanded` keys, wrong visits, done=1, ...) even for a
 * key holder, but they cannot distinguish an earlier state from a later one:
 * a stateless cursor carries no record of which pages the caller has seen.
 * A05 must treat cursors as untrusted input and rely on the HMAC only
 * against callers outside the store trust domain; to prevent forward jumps
 * it needs its own session/page-order state (or must restart the traversal).
 *
 * K1 boundary / what this module does NOT do (do not read it as claiming):
 *   - A02 stays the only owner of objects, facets, content blobs, logical
 *     spaces, snapshot records and `promoted_from` edges; A04 never writes
 *     A02 registry files or blobs.
 *   - A03: region table parsing, text->region->page mapping, PNG decoding and
 *     page-image extraction.  A04 composes whatever objects/facets A02
 *     registered (for example an A03 region object).
 *   - A05: CLI commands, external import and plugin single-call registration,
 *     `holo.derivation.v1` records, invocation counting and bundle assembly.
 *     A04 exposes C API results (ordered items, fixed sources, read status,
 *     occurrence list) that A05/CLI can serialize; A04 has no CLI, no import
 *     command, no plugin call and no file writing other than its own
 *     composition store.
 *   - No automatic triggers or orchestration: opening, composing, traversing
 *     and tracing are explicit read-only calls; nothing runs a plugin, a
 *     pipeline, a scheduler or a retry loop.  Store fields `trigger`, `auto`,
 *     `automatic`, `auto_trigger`, `on_open`, `schedule` are rejected
 *     AUTO_TRIGGER_FORBIDDEN and `pipeline`, `steps`, `workflow`,
 *     `orchestration` are rejected ORCHESTRATION_FORBIDDEN at load/put.
 *   - D/C: GC, retention, leases, writer locks, cross-repo pools and pointer
 *     mutation.  A04 never resolves CURRENT/FALLBACK; it only reads fixed
 *     pins and reports what A02 says.
 *
 * Structural node identity and limits (documented, checked, never silently
 * truncated):
 *   - A reference node is identified by (repo, object, facet role, pinned
 *     version) from the reference (snapshot id or unit@generation).  Two
 *     items with the same pinned identity are repetitions of the same node
 *     (selector/check differences do not change node identity).  A reference
 *     whose identity fields cannot be read gets an opaque hash-based node key
 *     and is rejected by A02 when evaluated.  A composition node is identified
 *     by its id (`C:<id>`).
 *   - Inline `children` are only allowed on a reference node that occurs
 *     exactly once in the store (a repeated reference node must be a leaf or
 *     use a named child composition).  This keeps "expand a node at most once,
 *     keep every repeated occurrence" unambiguous and is enforced at load/put
 *     as COMPOSITION_CORRUPT.  Consequence: a self/mutual cycle is expressed
 *     with named compositions (a composition item may point at an ancestor
 *     composition, including through a reference item's inline children).
 *   - Inline nesting is bounded by holo-json's nesting limit (32); a chain
 *     deeper than that is expressed with named child compositions.  Traversal
 *     itself is iterative and has no fixed depth/occurrence limit (the only
 *     limits are the caller's budgets and available memory).  Cursors list
 *     the expanded node set; documents and tests keep them small (a 120-level
 *     chain paginated one node per call is exercised in test_composition.c).
 *   - Identity caps: repo 64, object 128, facet role 32, snapshot 128,
 *     unit 64, generation 127, composition id 64, dependency id 64,
 *     provenance edge id 128, note 1023 bytes, title 255 bytes, pinned digest
 *     64 lowercase hex.  Oversized or malformed values are rejected with the
 *     documented error code, never truncated.  Manifest size is capped at
 *     64 MiB; an HCUR3 cursor of at most 4 MiB (including its HMAC tag) and at
 *     most 4096 stack frames / 8192 expanded node keys (a pagination point
 *     beyond that is rejected with
 *     CURSOR_INVALID instead of being truncated); an item has at most 16
 *     required and 16 optional reads (duplicates rejected); dependency
 *     records and composition/provenance counts are dynamic.  Provenance
 *     tracing follows at most 4096 nodes deep (deeper chains are rejected
 *     OUT_OF_MEMORY with an explanation, never silently cut).
 *
 * Outcomes / error convention:
 *   - `HoloCompOutcome` is the K1 §3.3/§11.2 vocabulary: ok, degraded,
 *     unavailable, partial, rejected.  Compose and traverse report `partial`
 *     when some item is unavailable but others are readable, `degraded` when
 *     all items are readable but optional dependencies are missing, `rejected`
 *     on any rejected item, and `ok` otherwise.
 *   - Error codes are the K1 §11.1 strings (same numeric values and names as
 *     HoloObjRefError, `holo_comp_error_name` returns the K1 name) plus
 *     module codes 200+ that are clearly not K1 codes.  `holo_comp_error_outcome`
 *     gives the K1 default outcome class (the seven K1 unavailable codes are
 *     `unavailable`, everything else `rejected`).
 *   - compose returns HOLO_COMP_OK for ok/degraded/partial and the rejected
 *     error code for rejected; traverse likewise (a page boundary is not an
 *     error: outcome ok/partial/degraded with complete=0, has_more=1);
 *     provenance_trace returns HOLO_COMP_OK even when a provenance cycle is
 *     marked.  Hard definition/IO errors are return values with a matching
 *     `result->error` where the result is filled.
 *   - A02's own resolution errors are passed through on compose items (K1
 *     error table: OBJECT_NOT_FOUND, OBJECT_NOT_IN_VERSION, EXTERNAL_REPO_OFFLINE,
 *     ...).  Traverse maps structural target-unknown A02 rejections
 *     (REPO_UNKNOWN, VERSION_NOT_FOUND, UNIT_UNKNOWN, OBJECT_NOT_FOUND,
 *     OBJECT_NOT_IN_VERSION, FACET_NOT_FOUND, FACET_REQUIRED) to
 *     REFERENCE_UNKNOWN as K1 §7.3/N68 require, and keeps the A02 detail in
 *     error_detail.
 *
 * Threading/ownership: a store handle is owned by one caller; a read handle
 * keeps its last committed manifest (append/replace through another handle is
 * not observed until re-open).  Evaluation is read-only and thread-safe for
 * distinct result objects on one handle; writes are single-writer.  Result
 * buffers are owned by the caller (`*_clear`); selected content is a fresh
 * copy and mutating it never changes the store or registry.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A02 registry handle (defined in holo/object_refs.h); only passed through. */
struct HoloObjRefRegistry;

#define HOLO_COMP_STORE_FORMAT "holo.composition-store.v1"
#define HOLO_COMP_STORE_MARKER "HOLOCOMP1"
#define HOLO_COMP_FORMAT_FILE "FORMAT"
#define HOLO_COMP_MANIFEST_FILE "compositions.json"
#define HOLO_COMP_MANIFEST_TMP "compositions.json.tmp"
#define HOLO_COMP_CURSOR_KEY_FILE "cursor.key"
#define HOLO_COMP_CURSOR_KEY_TMP "cursor.key.tmp"

#define HOLO_COMP_MAX_NOTE 1024
#define HOLO_COMP_MAX_TITLE 256
#define HOLO_COMP_MAX_PATH 8192
#define HOLO_COMP_MAX_KEY 512
#define HOLO_COMP_CURSOR_MAX (4u * 1024u * 1024u)

/* ------------------------------------------------------------------------- */
/* Outcomes (K1 §3.3 / §11.2)                                                */
/* ------------------------------------------------------------------------- */
typedef enum {
    HOLO_COMP_OUTCOME_OK = 0,
    HOLO_COMP_OUTCOME_DEGRADED = 1,
    HOLO_COMP_OUTCOME_UNAVAILABLE = 2,
    HOLO_COMP_OUTCOME_PARTIAL = 3,
    HOLO_COMP_OUTCOME_REJECTED = 4
} HoloCompOutcome;

/* ------------------------------------------------------------------------- */
/* Error codes                                                               */
/*                                                                           */
/* 1..64 are the K1 §11.1 table in table order (identical numeric values and */
/* names as HoloObjRefError); 200+ are module codes and are NOT K1 codes.    */
/* ------------------------------------------------------------------------- */
typedef enum {
    HOLO_COMP_OK = 0,
    /* ---- K1 §11.1, table order ---- */
    HOLO_COMP_ERR_REF_FORMAT_INVALID = 1,
    HOLO_COMP_ERR_UNKNOWN_REF_VERSION = 2,
    HOLO_COMP_ERR_REF_FIELD_REQUIRED = 3,
    HOLO_COMP_ERR_REF_FIELD_UNKNOWN = 4,
    HOLO_COMP_ERR_REF_TYPE_INVALID = 5,
    HOLO_COMP_ERR_REPO_ID_INVALID = 6,
    HOLO_COMP_ERR_OBJECT_ID_INVALID = 7,
    HOLO_COMP_ERR_PATH_NOT_IDENTITY = 8,
    HOLO_COMP_ERR_URL_NOT_IDENTITY = 9,
    HOLO_COMP_ERR_VOLUME_NOT_IDENTITY = 10,
    HOLO_COMP_ERR_PART_NOT_IDENTITY = 11,
    HOLO_COMP_ERR_CURSOR_NOT_IDENTITY = 12,
    HOLO_COMP_ERR_MUTABLE_CURRENT_FORBIDDEN = 13,
    HOLO_COMP_ERR_VERSION_KIND_FORBIDDEN = 14,
    HOLO_COMP_ERR_GENERATION_ID_INVALID = 15,
    HOLO_COMP_ERR_SNAPSHOT_ID_INVALID = 16,
    HOLO_COMP_ERR_FACET_ROLE_UNSUPPORTED = 17,
    HOLO_COMP_ERR_FACET_MEDIA_MISMATCH = 18,
    HOLO_COMP_ERR_SELECTOR_KIND_UNSUPPORTED = 19,
    HOLO_COMP_ERR_SELECTOR_NOT_ALLOWED_FOR_FACET = 20,
    HOLO_COMP_ERR_REPO_UNKNOWN = 21,
    HOLO_COMP_ERR_REPO_NOT_MOUNTED = 22,
    HOLO_COMP_ERR_EXTERNAL_REPO_OFFLINE = 23,
    HOLO_COMP_ERR_VERSION_NOT_FOUND = 24,
    HOLO_COMP_ERR_VERSION_NOT_RETAINED = 25,
    HOLO_COMP_ERR_UNIT_UNKNOWN = 26,
    HOLO_COMP_ERR_SNAPSHOT_CORRUPT = 27,
    HOLO_COMP_ERR_OBJECT_NOT_FOUND = 28,
    HOLO_COMP_ERR_OBJECT_NOT_IN_VERSION = 29,
    HOLO_COMP_ERR_FACET_NOT_FOUND = 30,
    HOLO_COMP_ERR_FACET_REQUIRED = 31,
    HOLO_COMP_ERR_BYTE_RANGE_INVALID = 32,
    HOLO_COMP_ERR_BYTE_RANGE_OUT_OF_BOUNDS = 33,
    HOLO_COMP_ERR_BYTE_RANGE_OUTSIDE_OBJECT = 34,
    HOLO_COMP_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY = 35,
    HOLO_COMP_ERR_INVALID_UTF8 = 36,
    HOLO_COMP_ERR_DIGEST_FORMAT_INVALID = 37,
    HOLO_COMP_ERR_DIGEST_MISMATCH = 38,
    HOLO_COMP_ERR_RECT_INVALID = 39,
    HOLO_COMP_ERR_RECT_OUT_OF_BOUNDS = 40,
    HOLO_COMP_ERR_COORDINATE_SPACE_INVALID = 41,
    HOLO_COMP_ERR_PRECISION_REQUIRED = 42,
    HOLO_COMP_ERR_PRECISION_NOT_AVAILABLE = 43,
    HOLO_COMP_ERR_PRECISION_CLAIM_VIOLATION = 44,
    HOLO_COMP_ERR_IMAGE_TEXT_ONLY_VARIANT = 45,
    HOLO_COMP_ERR_IMAGE_MISSING_PAGE_IMAGE = 46,
    HOLO_COMP_ERR_REQUIRED_DEPENDENCY_MISSING = 47,
    HOLO_COMP_ERR_DEPENDENCY_UNKNOWN = 48,
    HOLO_COMP_ERR_REFERENCE_CYCLE = 49,
    HOLO_COMP_ERR_REFERENCE_UNKNOWN = 50,
    HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED = 51,
    HOLO_COMP_ERR_PROVENANCE_TARGET_UNKNOWN = 52,
    HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN = 53,
    HOLO_COMP_ERR_REFERENCE_SET_UNCERTAIN = 54,
    HOLO_COMP_ERR_SNAPSHOT_PROTECTED = 55,
    HOLO_COMP_ERR_READER_LEASE_ACTIVE = 56,
    HOLO_COMP_ERR_WRITER_LOCKED = 57,
    HOLO_COMP_ERR_ATOMIC_WRITE_FAILED = 58,
    HOLO_COMP_ERR_SNAPSHOT_INCOMPLETE = 59,
    HOLO_COMP_ERR_INCOMPLETE_DERIVATION_RECORD = 60,
    HOLO_COMP_ERR_DERIVATION_CONFLICT = 61,
    HOLO_COMP_ERR_AUTO_TRIGGER_FORBIDDEN = 62,
    HOLO_COMP_ERR_ORCHESTRATION_FORBIDDEN = 63,
    HOLO_COMP_ERR_PLUGIN_NOT_INSTALLED = 64,
    /* ---- module-level codes (NOT K1 codes) ---- */
    HOLO_COMP_ERR_COMPOSITION_FORMAT_UNKNOWN = 200,
    HOLO_COMP_ERR_COMPOSITION_CORRUPT = 201,
    HOLO_COMP_ERR_COMPOSITION_NOT_FOUND = 202,
    HOLO_COMP_ERR_IO = 203,
    HOLO_COMP_ERR_INVALID_ARGUMENT = 204,
    HOLO_COMP_ERR_OUT_OF_MEMORY = 205,
    HOLO_COMP_ERR_CURSOR_INVALID = 206
} HoloCompError;

/* K1 machine name ("REFERENCE_CYCLE", ...) or module name
 * ("COMPOSITION_CORRUPT", ...); never NULL. */
const char *holo_comp_error_name(HoloCompError error);

/* Outcome class implied by an error (K1 §3.3): OK for HOLO_COMP_OK,
 * UNAVAILABLE for the K1 unavailable reasons, REJECTED otherwise. */
HoloCompOutcome holo_comp_error_outcome(HoloCompError error);
const char *holo_comp_outcome_name(HoloCompOutcome outcome);

/* ------------------------------------------------------------------------- */
/* Opaque store handle                                                       */
/* ------------------------------------------------------------------------- */
typedef struct HoloCompositionStore HoloCompositionStore;

/*
 * Opens (or, with `create` != 0, initialises) a composition store directory.
 *
 * create only initialises when the directory has neither FORMAT nor
 * compositions.json; an existing store is never reset.  A missing FORMAT
 * marker (even when compositions.json is present) is
 * COMPOSITION_FORMAT_UNKNOWN: without the marker the store version cannot be
 * established.  A FORMAT marker without a manifest, and a malformed manifest
 * (bad JSON, unknown fields, bad definitions, ...), are COMPOSITION_CORRUPT.
 * Unknown FORMAT markers and unknown manifest `format` values are
 * COMPOSITION_FORMAT_UNKNOWN and are never read as v1.  A missing directory
 * with create=0 is COMPOSITION_NOT_FOUND.
 *
 * `*out` is set only on success.  `error` may be NULL.
 *
 * A brand-new store (create != 0, no FORMAT and no manifest) also gets a
 * random cursor authentication key in `cursor.key`; see the overview.  An
 * existing store that has no cursor.key (or a malformed one) is still opened
 * normally - open never creates, repairs or rotates the key - but issuing or
 * accepting a pagination cursor on it is CURSOR_INVALID.  A legacy store can
 * therefore be read, composed, reordered and traversed in full, but not
 * paginated until it is recreated.
 */
HoloCompError holo_comp_open(const char *dir, int create,
                             HoloCompositionStore **out, char *error,
                             size_t error_len);

/* Frees the handle; does not write.  NULL is accepted. */
void holo_comp_close(HoloCompositionStore *store);

/* ------------------------------------------------------------------------- */
/* Store mutation (explicit calls only; each is atomic)                      */
/* ------------------------------------------------------------------------- */
/*
 * `comp_json` is one composition object:
 *
 *   {"id":"album-01","repo":"repo-album","snapshot":"snap-0001",
 *    "title":"...",                       // optional
 *    "items":[
 *      {"order":1,"note":"local note",    // order required = 1..N
 *       "reads":["dep-a"],                // optional required deps
 *       "optional_reads":["dep-b"],       // optional deps
 *       "pinned_sha256":"<64 hex>",       // optional fixed selected digest
 *       "ref":{ ...holo.object-ref.v1... },
 *       "children":[ ...items... ]},      // optional inline children
 *      {"order":2,"composition":"page-1"} // named child composition
 *    ]}
 *
 * Every item has exactly one of `ref` or `composition`, and `children` only
 * with `ref`.  `order` must equal the 1-based position in its list.
 * Replacing an existing id is allowed (a composition document may be
 * reordered or edited) and never touches the A02 registry; identical content
 * is an idempotent no-op.  Rejected definitions write nothing.
 */
HoloCompError holo_comp_put_composition(HoloCompositionStore *store,
                                        const char *comp_json, char *error,
                                        size_t error_len);

/*
 * `dep_json` is one read-dependency record:
 *
 *   {"dep_id":"dep-src-pages","kind":"local-text","repo":"repo-src",
 *    "unit":"unit-docs","generation":"gen-0003","source":"pages",
 *    "anchor_ref":{ ...holo.object-ref.v1... },   // required, fixed pin
 *    "content_sha256":"<64 hex>"}                 // optional selected pin
 *
 * kind is one of local-text, local-image, local-note, external.  The anchor
 * is the exact fixed reference whose resolvability decides availability;
 * `repo`/`unit`/`generation` are cross-checked against the resolved anchor
 * when it resolves ok.  Replacing an existing dep_id is allowed.
 */
HoloCompError holo_comp_put_dependency(HoloCompositionStore *store,
                                       const char *dep_json, char *error,
                                       size_t error_len);

/*
 * `edge_json` is one provenance edge:
 *
 *   {"id":"prov-cycle-0001","kind":"see_also",
 *    "from":{"repo":"repo-src","object":"p03r02","facet":"ocr-text"},
 *    "to":{ ...holo.object-ref.v1... },  // fixed target; no CURRENT/latest
 *    "operation_ref":"...","recorded_at":"...","recorded_by":"..."}
 *
 * kind must not be a structural label (composed_of/part_of); `to` must be a
 * pinned holo.object-ref.v1 object.  Replacing an existing id is allowed.
 */
HoloCompError holo_comp_put_provenance_edge(HoloCompositionStore *store,
                                            const char *edge_json, char *error,
                                            size_t error_len);

/* Read-only store statistics (for reopen/introspection tests). */
typedef struct HoloCompStats {
    size_t compositions;
    size_t dependencies;
    size_t provenance_edges;
    size_t items;       /* every item occurrence, including nested children */
    size_t ref_nodes;   /* distinct reference nodes */
    size_t comp_nodes;  /* distinct composition nodes */
} HoloCompStats;

HoloCompError holo_comp_stats(const HoloCompositionStore *store,
                              HoloCompStats *out);

/* ------------------------------------------------------------------------- */
/* Evaluation results                                                        */
/* ------------------------------------------------------------------------- */
typedef enum {
    HOLO_COMP_NODE_COMPOSITION = 0,
    HOLO_COMP_NODE_REF = 1
} HoloCompNodeKind;

/* One evaluated read dependency of an item. */
typedef struct HoloCompDepStatus {
    char dep_id[65];
    int optional;       /* 1 when listed in optional_reads */
    int available;      /* 1 when the anchor resolved ok (and pin matched) */
    HoloCompError error; /* OK when available; reason otherwise */
    char error_name[40];
    int item_order;     /* order of the owning item (0 outside compose/traverse) */
} HoloCompDepStatus;

/*
 * One evaluated item occurrence (compose item or traversal occurrence).
 * Zero-initialised by the API; release with the owning result's `*_clear`.
 */
typedef struct HoloCompOccurrence {
    size_t visit;            /* 1-based visit in the traversal session (compose: order) */
    int depth;               /* edges from the traversal start; start = 0 */
    HoloCompNodeKind kind;   /* composition node or reference node */
    int duplicate;           /* 1: repeated reach; occurrence kept, not re-expanded */
    int cycle_back_edge;     /* 1: this occurrence closes a structural cycle */
    int order;               /* item order in its parent (0 for the start node) */
    char node_key[HOLO_COMP_MAX_KEY];
    char *path;              /* malloc'd display path, " > " separated */
    char comp_id[65];        /* composition node id when kind == COMPOSITION */

    /* fixed source identity (from the item's reference) */
    char repo[65];
    char object[129];
    char facet[32];
    char version_kind[24];    /* snapshot | generation | "" */
    char version_value[200];  /* snapshot id or unit@generation */
    char resolved_snapshot[129];
    char resolved_generation[128];
    char note[HOLO_COMP_MAX_NOTE]; /* local annotation; never source content */
    char source_status[48];   /* ok | external_repo_offline | ... | rejected */

    int has_pinned;
    char pinned_sha256[65];
    int pinned_matches;       /* -1 n/a, 0 mismatch, 1 matches selected bytes */
    char content_sha256[65];
    char selected_sha256[65];
    unsigned char *selected;  /* malloc'd, NUL-terminated; NULL when unreadable */
    size_t selected_len;

    /* A02 promoted_from edge when the target is a promoted node.  The
     * promoted_* fields carry the fixed source identity of the edge;
     * promoted_sha256 is the fixed content digest recorded on that edge
     * (K1 §7.1 to_content_sha256), NOT the selector-narrowed selected
     * digest (compare selected_sha256). */
    int has_promoted_from;
    char promoted_repo[65];
    char promoted_object[129];
    char promoted_facet[32];
    char promoted_snapshot[129];
    char promoted_sha256[65];

    HoloCompOutcome outcome;  /* ok | unavailable | rejected */
    HoloCompError error;
    char error_name[40];

    HoloCompDepStatus *deps;  /* reads followed by optional_reads */
    size_t dep_count;
} HoloCompOccurrence;

typedef struct HoloCompComposeResult {
    HoloCompOutcome outcome;  /* ok | degraded | partial | rejected */
    HoloCompError error;
    char error_name[40];
    char error_detail[256];
    char composition[65];
    char repo[65];
    char snapshot[129];
    char title[HOLO_COMP_MAX_TITLE];
    HoloCompOccurrence *items; /* one per top-level item, in order */
    size_t item_count;
    HoloCompDepStatus *missing_optional; /* all unavailable optional reads */
    size_t missing_optional_count;
    int local_readable;       /* >=1 item returned locally readable bytes */
} HoloCompComposeResult;

/* Frees items/deps/selected/paths and zeroes the struct.  Safe on zeroed input. */
void holo_comp_compose_result_clear(HoloCompComposeResult *result);

typedef struct HoloCompTraverseRequest {
    const char *start;      /* composition id, required */
    long long max_depth;    /* hard depth cap; start is depth 0; >=0 */
    int has_max_nodes;      /* 0: no node-visit budget; 1: use max_nodes */
    long long max_nodes;    /* hard node-visit cap incl. duplicate arrivals; >=0 */
    long long page_nodes;   /* 0: unlimited page; >=1: max occurrences per call */
    long long page_bytes;   /* 0: unlimited page; >=1: max selected content bytes */
    const char *cursor;     /* NULL for a fresh traversal; previous next_cursor
                             * (HCUR3: HMAC-authenticated, bound to the store
                             * directory/manifest/generation and request) */
} HoloCompTraverseRequest;

/* Fills the documented defaults: max_depth=64, no max_nodes, unlimited page. */
void holo_comp_traverse_request_default(HoloCompTraverseRequest *request);

typedef struct HoloCompTraverseResult {
    HoloCompOutcome outcome;  /* ok | degraded | partial | rejected */
    HoloCompError error;
    char error_name[40];
    char error_detail[256];
    int complete;             /* 1: traversal finished; 0: page budget stopped it */
    int has_more;             /* 1: resume with next_cursor */
    char *next_cursor;        /* malloc'd, NULL when complete/error */
    long long visits;         /* node visits so far in this traversal session */
    long long max_depth;
    int has_max_nodes;
    long long max_nodes;
    int cycle_found;
    char *cycle_path;         /* malloc'd "a > b > a" when cycle_found */
    int budget_kind;          /* 0 none, 1 max_depth, 2 max_nodes (on budget error) */
    HoloCompOccurrence *occurrences;
    size_t occurrence_count;
    char **duplicate_reaches; /* malloc'd labels reached more than once */
    size_t duplicate_reach_count;
    HoloCompDepStatus *missing_optional;
    size_t missing_optional_count;
} HoloCompTraverseResult;

void holo_comp_traverse_result_clear(HoloCompTraverseResult *result);

typedef struct HoloCompProvenanceEdgeView {
    char edge_id[129];
    char kind[32];
    char from_repo[65];
    char from_object[129];
    char from_facet[32];
    char to_repo[65];
    char to_object[129];
    char to_facet[32];
    char to_snapshot[129];
    char to_sha256[65];
    char operation_ref[128];
    int cycle_edge;
    int unknown_target;
} HoloCompProvenanceEdgeView;

typedef struct HoloCompProvenanceResult {
    HoloCompOutcome outcome;  /* ok */
    HoloCompError error;
    char error_name[40];
    char error_detail[256];
    int provenance_cycle;     /* cycle marked; never blocks */
    int blocked;              /* always 0 (K1 §7.1) */
    int readable;             /* start reference resolves ok right now */
    char *cycle_path;         /* malloc'd "p03r02 > p07r01 > p03r02" */
    char **cycle_edges;       /* malloc'd edge ids on the cycle */
    size_t cycle_edge_count;
    char **cycle_contains;    /* malloc'd object labels on the cycle */
    size_t cycle_contains_count;
    char **unknown_targets;   /* malloc'd "repo/object" not followed */
    size_t unknown_target_count;
    HoloCompProvenanceEdgeView *edges; /* edges examined, in DFS order */
    size_t edge_count;
    char **visited;           /* malloc'd "repo/object" nodes visited */
    size_t visited_count;
} HoloCompProvenanceResult;

void holo_comp_provenance_result_clear(HoloCompProvenanceResult *result);

/* ------------------------------------------------------------------------- */
/* Operations                                                                */
/* ------------------------------------------------------------------------- */
/*
 * Evaluates one composition's top-level items in order (G01 compose
 * semantics).  It does not descend into child compositions or inline
 * children; use traverse for recursive split/deep chains and cycle/budget
 * handling.  Each item is evaluated as follows:
 *
 *   1. required `reads` are checked first; an unavailable required dependency
 *      makes the item `unavailable` with that reason and the reference is not
 *      resolved; an unknown dependency id is a rejected definition error
 *      (DEPENDENCY_UNKNOWN);
 *   2. the reference is resolved against `reg`; A02's outcome/error is kept
 *      (`ok` -> item ok, `unavailable` -> item unavailable, `rejected` ->
 *      item rejected); a `pinned_sha256` mismatch is item rejected
 *      DIGEST_MISMATCH; a promoted node reports its promoted_from edge;
 *   3. optional `optional_reads` are evaluated and unavailable ones are
 *      recorded in `missing_optional` without blocking the item.
 *
 * Overall outcome: rejected if any item is rejected; else partial if any
 * item is unavailable; else degraded if any optional read is missing; else ok.
 * `local_readable` is 1 when at least one item returned readable local bytes
 * (an offline external item can never be ok, so local items and the local
 * note stay readable in a partial composition).
 *
 * Returns the rejected error code when outcome is rejected; otherwise
 * HOLO_COMP_OK.  `result` is always cleared first and filled when possible.
 */
HoloCompError holo_comp_compose(const HoloCompositionStore *store,
                                const struct HoloObjRefRegistry *reg,
                                const char *composition_id,
                                HoloCompComposeResult *result, char *error,
                                size_t error_len);

/*
 * Recursive traversal of a composition (ordered deep chain) with caller
 * budgets and cursor continuation; see the header overview and
 * HoloCompTraverseRequest.  Occurrences are emitted in deterministic DFS
 * pre-order:
 *
 *   - the start composition is the first occurrence (depth 0, order 0);
 *   - each of its items follows in order (depth 1); an item's children follow
 *     depth-first before the next sibling;
 *   - every reference occurrence is evaluated like a compose item (read
 *     dependencies, resolution, pins, note, local bytes);
 *   - structural target-unknown -> rejected REFERENCE_UNKNOWN; a target on the
 *     current stack -> rejected REFERENCE_CYCLE (back-edge occurrence appended);
 *     `max_depth`/`max_nodes` exceeded -> rejected DEPTH_BUDGET_EXCEEDED;
 *   - a repeated reach not on the stack is emitted with duplicate=1, keeps
 *     its position/order/note, and its subtree is not expanded again.
 *
 * A page budget (`page_nodes` / `page_bytes`) may stop the call between
 * occurrences: result is not an error, complete=0, has_more=1 and
 * next_cursor is set.  Calling again with the same start/hard budgets
 * (max_depth/max_nodes) on the same, unmodified store and
 * `request->cursor = next_cursor` continues exactly where it stopped; the
 * concatenation of pages equals a single full traversal.  A NULL (or empty
 * string) `request->cursor` starts a fresh traversal.  Page sizes may
 * change between calls.  A cursor from another store, a cursor whose store
 * changed since (including across close/open), a legacy HCUR1/HCUR2 token, a
 * cursor edited/re-signed without the store key (or with the wrong key), or
 * a cursor on a store with a missing/malformed cursor.key is rejected with
 * CURSOR_INVALID; so is a cursor that is inconsistent with the store's
 * deterministic DFS prefix (stack/expanded/visits).  A cursor re-signed
 * with the real cursor.key is accepted whenever it names a genuinely
 * reachable DFS prefix state (see the threat model in the overview): earlier
 * states re-emit delivered occurrences, and later states (a real
 * page-2/page-3 cursor, a mid-page or near-completion state) silently skip
 * items not yet delivered and still finish with complete=1.  Cursors are
 * therefore not proof of page order or completeness against a key holder;
 * A05 needs its own session/page-order state for that.  A rejected
 * occurrence (e.g. pinned digest mismatch or unknown dependency) sets outcome
 * rejected and returns that error after the traversal pass; structural errors
 * abort immediately.  On any error complete=0 and next_cursor is NULL.
 */
HoloCompError holo_comp_traverse(const HoloCompositionStore *store,
                                 const struct HoloObjRefRegistry *reg,
                                 const HoloCompTraverseRequest *request,
                                 HoloCompTraverseResult *result, char *error,
                                 size_t error_len);

/*
 * Traces provenance edges from `start_ref_json`.  Edges come from A02
 * `promoted_from` records (holo_objref_provenance_*) and the store's declared
 * `provenance_edges`.  The start reference is validated like a pinned
 * reference and resolved only to report `readable`; provenance edges are never
 * followed to read content.
 *
 * A provenance cycle is marked (`provenance_cycle=1`, cycle_path/cycle_edges/
 * cycle_contains) and `blocked` stays 0; the read of the start reference is
 * unaffected.  Target refs that do not resolve to a known object (or whose
 * target is not in the pinned version) are recorded in `unknown_targets` and
 * not followed.  `follow` fields and unpinned targets were already rejected at
 * load/put with PROVENANCE_FOLLOW_FORBIDDEN.
 *
 * Start validation: `version.kind` must be `snapshot` or `generation`; any
 * other kind (including CURRENT/latest/fallback used as a kind, `*`, cursor,
 * volume) is VERSION_KIND_FORBIDDEN (14), and a mutable token in the
 * id/generation of a valid kind is PROVENANCE_FOLLOW_FORBIDDEN (53).  Bad
 * JSON, missing/invalid format, missing repo/object, invalid identity fields
 * and unknown reference fields return their matching reference error instead
 * of OK/readable=0.  A valid start that merely resolves to an unknown,
 * offline or otherwise unavailable object is a completed trace with
 * readable=0 (and is still traced by repo/object).
 *
 * Returns HOLO_COMP_OK for a completed trace (including cycle/unknown
 * targets); hard errors (bad arguments, malformed start ref) return the
 * corresponding code.
 */
HoloCompError holo_comp_provenance_trace(const HoloCompositionStore *store,
                                         const struct HoloObjRefRegistry *reg,
                                         const char *start_ref_json,
                                         HoloCompProvenanceResult *result,
                                         char *error, size_t error_len);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_COMPOSITION_H */
