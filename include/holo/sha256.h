#ifndef HOLO_SHA256_H
#define HOLO_SHA256_H

/*
 * holo-sha256: FIPS 180-4 SHA-256, no dependencies.
 * Used to pin plugin binaries in plugins.lock.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void holo_sha256(const void *data, size_t len, uint8_t out[32]);

/* Writes 64 lowercase hex characters plus a NUL terminator. */
void holo_sha256_hex(const void *data, size_t len, char out[65]);

/*
 * Streaming form, for files too large to hold in memory (a multi-gigabyte
 * nodes.jsonl is hashed for index freshness without being read whole).
 */
typedef struct HoloSha256 {
    uint32_t state[8];
    uint64_t total;
    uint8_t block[64];
    size_t used;
} HoloSha256;

void holo_sha256_init(HoloSha256 *ctx);
void holo_sha256_update(HoloSha256 *ctx, const void *data, size_t len);
void holo_sha256_final(HoloSha256 *ctx, uint8_t out[32]);
void holo_sha256_hex_digest(const uint8_t digest[32], char out[65]);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_SHA256_H */
