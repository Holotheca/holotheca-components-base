#ifndef HOLO_BUNDLE_H
#define HOLO_BUNDLE_H

/*
 * holo-bundle: Holotheca native single-file package for one primary source
 * database (plus any corpora that share it).  The format is independent of
 * .holo, .holoset, volumes and ABI 4; see docs/bundle-v1.md in the spec.
 *
 * The reader never invokes SQLite and never extracts the package.  Tables are
 * streamed through a fixed logical block address space, row directories give
 * direct row access, and typed values preserve SQLite storage classes.
 */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLO_BUNDLE_HEADER_SIZE 4096u
#define HOLO_BUNDLE_BLOCK_SIZE 65536u

typedef struct HoloBundle HoloBundle;
typedef struct HoloBundleTable HoloBundleTable;

typedef enum {
    HOLO_BUNDLE_NULL = 0,
    HOLO_BUNDLE_INTEGER = 1,
    HOLO_BUNDLE_REAL = 2,
    HOLO_BUNDLE_TEXT = 3,
    HOLO_BUNDLE_BLOB = 4
} HoloBundleValueType;

typedef struct HoloBundleValue {
    HoloBundleValueType type;
    long long integer;
    double real;
    const unsigned char *bytes; /* TEXT (UTF-8/surrogate-escaped bytes) or BLOB */
    size_t len;
} HoloBundleValue;

typedef struct HoloBundleColumn {
    const char *name;
    const char *declared_type;
    int not_null;
    int primary_key;
} HoloBundleColumn;

typedef struct HoloBundleAttachment {
    const char *name;
    const char *role;
    uint64_t logical_offset;
    uint64_t length;
    const char *sha256;
} HoloBundleAttachment;

/* Process-wide counters for physical block loads performed by bundle readers.
 * Cache hits are counted separately and do not add to the byte counters. */
typedef struct HoloBundleReadStats {
    uint64_t blocks_loaded;
    uint64_t cache_hits;
    uint64_t block_header_bytes;
    uint64_t stored_payload_bytes;
    uint64_t raw_block_bytes;
    uint64_t raw_blocks;
    uint64_t compressed_blocks;
} HoloBundleReadStats;

void holo_bundle_read_stats_reset(void);
void holo_bundle_read_stats(HoloBundleReadStats *out);
/* When HOLO_SQL_IO_STATS is set to a non-empty value, begin resets the
 * counters and end prints one JSON object to stderr.  Both are no-ops
 * otherwise; they are convenience hooks for measurement harnesses. */
int holo_bundle_io_stats_begin(void);
void holo_bundle_io_stats_end(void);

/* Opens the single file, validates header/footer/catalog and structural
 * ranges, and caches the parsed catalog.  Returns 0 on success. */
int holo_bundle_open(const char *path, HoloBundle **out, char *error,
                     size_t error_len);
void holo_bundle_close(HoloBundle *bundle);

const char *holo_bundle_package_id(const HoloBundle *bundle);
/* Hex SHA-256 of the embedded catalog bytes (the version identity bound by
 * the header/footer).  Writes 64 lowercase hex digits and a NUL. */
void holo_bundle_catalog_digest(const HoloBundle *bundle, char out[65]);
uint64_t holo_bundle_file_size(const HoloBundle *bundle);
uint64_t holo_bundle_block_count(const HoloBundle *bundle);

size_t holo_bundle_table_count(const HoloBundle *bundle);
const HoloBundleTable *holo_bundle_table_at(const HoloBundle *bundle,
                                            size_t index);
/* Returns NULL when absent. */
const HoloBundleTable *holo_bundle_table_by_name(const HoloBundle *bundle,
                                                 const char *name);
const char *holo_bundle_table_name(const HoloBundleTable *table);
const char *holo_bundle_table_origin(const HoloBundleTable *table);
size_t holo_bundle_table_row_count(const HoloBundleTable *table);
size_t holo_bundle_table_column_count(const HoloBundleTable *table);
const HoloBundleColumn *holo_bundle_table_column(const HoloBundleTable *table,
                                                 size_t index);

/* Reads typed columns directly from the block-addressed row record. */
int holo_bundle_row_decode(const unsigned char *record, size_t record_len,
                           HoloBundleValue *values, size_t capacity,
                           size_t *value_count, char *error, size_t error_len);

/* Allocates one raw row record (caller releases with holo_bundle_free).
 * `record_len` is the exact directory range, including the u32 value count. */
int holo_bundle_row_record(const HoloBundle *bundle,
                           const HoloBundleTable *table, size_t row,
                           unsigned char **record, size_t *record_len,
                           char *error, size_t error_len);
void holo_bundle_free_buffer(void *buffer);

size_t holo_bundle_attachment_count(const HoloBundle *bundle);
const HoloBundleAttachment *holo_bundle_attachment_at(const HoloBundle *bundle,
                                                      size_t index);
int holo_bundle_attachment_read(const HoloBundle *bundle, size_t index,
                                unsigned char **out, size_t *out_len,
                                char *error, size_t error_len);

/*
 * Deep verification: every physical block header/CRC, decompression, every
 * row directory and every row record (typed value boundaries and value count)
 * and every attachment SHA-256 and byte length.  Writes a JSON summary.
 */
int holo_bundle_verify(const HoloBundle *bundle, char *out, size_t out_cap,
                       char *error, size_t error_len);

/* Thin CLI surface for `holotheca bundle ...`; returns process exit code. */
int holo_bundle_main(int argc, const char *const *argv);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_BUNDLE_H */
