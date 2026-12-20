#ifndef HOLO_ED25519_H
#define HOLO_ED25519_H

/*
 * Ed25519 signatures (RFC 8032), C ABI.
 *
 * Implemented in Zig (ADR-0012 route B); callers only see raw byte buffers.
 * Keys and signatures are binary, never hex strings or JSON.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLO_ED25519_PUBLIC_KEY_BYTES 32
#define HOLO_ED25519_SECRET_KEY_BYTES 32
#define HOLO_ED25519_SIGNATURE_BYTES 64

/* Returns 0 when the signature is valid, nonzero otherwise. */
int holo_ed25519_verify(const unsigned char *public_key,
                        const unsigned char *message, size_t message_len,
                        const unsigned char *signature);

/* Signs `message` with a 32-byte secret key (RFC 8032 seed). */
int holo_ed25519_sign(const unsigned char *secret_key,
                      const unsigned char *message, size_t message_len,
                      unsigned char *out_signature);

/* Derives the 32-byte public key from a 32-byte secret key. */
int holo_ed25519_public_key(const unsigned char *secret_key,
                            unsigned char *out_public);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_ED25519_H */
