#ifndef HOLO_JSON_H
#define HOLO_JSON_H

/*
 * holo-json: minimal, dependency-free JSON reader for Holotheca components.
 *
 * Scope on purpose: enough to validate manifests and control messages
 * (objects, arrays, strings with escapes, integers, booleans, null).
 * Not supported and rejected: floats/exponents, duplicate keys, trailing
 * bytes, nesting deeper than HOLO_JSON_MAX_DEPTH.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HOLO_JSON_NULL = 0,
    HOLO_JSON_BOOL = 1,
    HOLO_JSON_INTEGER = 2,
    HOLO_JSON_STRING = 3,
    HOLO_JSON_ARRAY = 4,
    HOLO_JSON_OBJECT = 5,
    HOLO_JSON_REAL = 6
} HoloJsonType;

#define HOLO_JSON_MAX_DEPTH 32
#define HOLO_JSON_MAX_NODES 1048576
#define HOLO_JSON_MAX_STRING 1048576

typedef struct HoloJsonValue HoloJsonValue;
typedef struct HoloJson HoloJson;

/* Parse `len` bytes of UTF-8 JSON. Returns NULL and writes `error` on failure. */
HoloJson *holo_json_parse(const char *text, size_t len, char *error,
                          size_t error_len);
void holo_json_free(HoloJson *document);

const HoloJsonValue *holo_json_root(const HoloJson *document);
HoloJsonType holo_json_type(const HoloJsonValue *value);

/* Scalars. Return 0 and leave the out-param untouched when the type differs. */
int holo_json_get_integer(const HoloJsonValue *value, long long *out);
int holo_json_get_real(const HoloJsonValue *value, double *out);
int holo_json_get_bool(const HoloJsonValue *value, int *out);
/* Returns a NUL-terminated, unescaped copy owned by the document; `len` optional. */
const char *holo_json_get_string(const HoloJsonValue *value, size_t *len);
/*
 * Compact JSON serialization of a parsed value (object key order preserved).
 * Returns a malloc'd NUL-terminated string and writes the byte length without
 * the NUL to *len when len is non-NULL; NULL on OOM.
 */
char *holo_json_stringify(const HoloJsonValue *value, size_t *len);

/* Containers: size works for arrays and objects; at/key require the matching type. */
size_t holo_json_size(const HoloJsonValue *value);
const HoloJsonValue *holo_json_at(const HoloJsonValue *value, size_t index);
const char *holo_json_key(const HoloJsonValue *value, size_t index);

/* Object lookup. Returns NULL when absent or when `value` is not an object. */
const HoloJsonValue *holo_json_get(const HoloJsonValue *value,
                                   const char *key);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_JSON_H */
