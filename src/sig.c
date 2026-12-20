/* SPDX-License-Identifier: Apache-2.0 */
/* holo-sig: detached signatures for release artifacts (ADR-0012). */
#include "holo/sig.h"
#include "holo/io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "holo/ed25519.h"
#include "holo/io.h"

static const unsigned char SIG_MAGIC[HOLO_SIG_MAGIC_BYTES] = {
    'H', 'O', 'L', 'O', 'S', 'I', 'G', '1',
};

/* 64 MiB is far above any plugin or unit archive we ship; it bounds a
 * hostile file from driving the host out of memory. */
#define MAX_SIGNED_BYTES (64u * 1024u * 1024u)

static int sig_path_for(const char *file, char *out, size_t out_len) {
    int written = snprintf(out, out_len, "%s.sig", file);
    return written > 0 && (size_t)written < out_len ? 0 : -1;
}

static int read_bytes(const char *path, unsigned char **out, size_t *out_len) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    long size = ftell(file);
    if (size < 0 || (unsigned long)size > MAX_SIGNED_BYTES) {
        fclose(file);
        return -1;
    }
    if (fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }
    unsigned char *bytes = (unsigned char *)malloc(size == 0 ? 1 : (size_t)size);
    if (bytes == NULL) {
        fclose(file);
        return -1;
    }
    size_t read = fread(bytes, 1, (size_t)size, file);
    fclose(file);
    if (read != (size_t)size) {
        free(bytes);
        return -1;
    }
    *out = bytes;
    *out_len = (size_t)size;
    return 0;
}

int holo_sig_write(const char *file, const unsigned char signature[HOLO_SIG_BYTES]) {
    if (file == NULL || signature == NULL) {
        return -1;
    }
    char path[4096];
    if (sig_path_for(file, path, sizeof(path)) != 0) {
        return -1;
    }
    FILE *out = holo_fopen(path, "wb");
    if (out == NULL) {
        return -1;
    }
    int ok = fwrite(SIG_MAGIC, 1, HOLO_SIG_MAGIC_BYTES, out) == HOLO_SIG_MAGIC_BYTES &&
             fwrite(signature, 1, HOLO_SIG_BYTES, out) == HOLO_SIG_BYTES;
    if (fclose(out) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

int holo_sig_read(const char *file, unsigned char signature[HOLO_SIG_BYTES]) {
    if (file == NULL || signature == NULL) {
        return -1;
    }
    char path[4096];
    if (sig_path_for(file, path, sizeof(path)) != 0) {
        return -1;
    }
    unsigned char bytes[HOLO_SIG_FILE_BYTES + 1];
    FILE *in = holo_fopen(path, "rb");
    if (in == NULL) {
        return -1;
    }
    size_t read = fread(bytes, 1, sizeof(bytes), in);
    int extra = fgetc(in);
    fclose(in);
    if (read != HOLO_SIG_FILE_BYTES || extra != EOF) {
        return -1;
    }
    if (memcmp(bytes, SIG_MAGIC, HOLO_SIG_MAGIC_BYTES) != 0) {
        return -1;
    }
    memcpy(signature, bytes + HOLO_SIG_MAGIC_BYTES, HOLO_SIG_BYTES);
    return 0;
}

int holo_sig_sign_file(const char *secret_key, const char *file) {
    if (secret_key == NULL || file == NULL) {
        return -1;
    }
    unsigned char *bytes = NULL;
    size_t len = 0;
    if (read_bytes(file, &bytes, &len) != 0) {
        return -1;
    }
    unsigned char signature[HOLO_SIG_BYTES];
    int rc = holo_ed25519_sign((const unsigned char *)secret_key, bytes, len, signature);
    free(bytes);
    if (rc != 0) {
        return -1;
    }
    return holo_sig_write(file, signature);
}

int holo_sig_verify_file(const char *public_key, const char *file) {
    if (public_key == NULL || file == NULL) {
        return -1;
    }
    unsigned char signature[HOLO_SIG_BYTES];
    if (holo_sig_read(file, signature) != 0) {
        return -1;
    }
    unsigned char *bytes = NULL;
    size_t len = 0;
    if (read_bytes(file, &bytes, &len) != 0) {
        return -1;
    }
    int rc = holo_ed25519_verify((const unsigned char *)public_key, bytes, len, signature);
    free(bytes);
    return rc == 0 ? 0 : -1;
}
