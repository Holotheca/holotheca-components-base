#ifndef HOLO_SIG_H
#define HOLO_SIG_H

/*
 * Detached Ed25519 signatures for release artifacts (ADR-0012).
 *
 * Layout of <file>.sig:
 *   magic "HOLOSIG1" (8 bytes) + 64-byte signature (72 bytes total)
 *
 * The signed message is the raw content of <file>. No canonicalisation and no
 * pre-hashing: Ed25519 hashes internally.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLO_SIG_MAGIC_BYTES 8
#define HOLO_SIG_BYTES 64
#define HOLO_SIG_FILE_BYTES (HOLO_SIG_MAGIC_BYTES + HOLO_SIG_BYTES)

/* Writes <file>.sig next to `file` with an already computed signature. */
int holo_sig_write(const char *file, const unsigned char signature[HOLO_SIG_BYTES]);

/* Reads <file>.sig; fails when missing, short, long, or with a bad magic. */
int holo_sig_read(const char *file, unsigned char signature[HOLO_SIG_BYTES]);

/* Signs `file` with a 32-byte secret key and writes <file>.sig. */
int holo_sig_sign_file(const char *secret_key, const char *file);

/*
 * Verifies <file> against <file>.sig and a 32-byte public key.
 * Returns 0 only when the signature is present and valid; a missing signature
 * is a failure, never a silent pass.
 */
int holo_sig_verify_file(const char *public_key, const char *file);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_SIG_H */
