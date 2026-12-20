/* SPDX-License-Identifier: Apache-2.0 */
/* holo-sig 自测：写/读/签/验 + 篡改与缺失路径。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#define get_pid() _getpid()
#else
#include <unistd.h>
#define get_pid() getpid()
#endif

#include "holo/sig.h"

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static int unhex(const char *hex, unsigned char *out, size_t out_len) {
    if (strlen(hex) != out_len * 2) {
        return -1;
    }
    for (size_t i = 0; i < out_len; i++) {
        unsigned value = 0;
        for (size_t j = 0; j < 2; j++) {
            char c = hex[i * 2 + j];
            value <<= 4;
            if (c >= '0' && c <= '9') {
                value |= (unsigned)(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                value |= (unsigned)(c - 'a' + 10);
            } else {
                return -1;
            }
        }
        out[i] = (unsigned char)value;
    }
    return 0;
}

static int write_file(const char *path, const char *content) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    size_t len = strlen(content);
    int ok = fwrite(content, 1, len, file) == len;
    fclose(file);
    return ok ? 0 : -1;
}

int main(void) {
    /* RFC 8032 TEST 1 keypair. */
    unsigned char sk[32];
    unsigned char pk[32];
    check("test key decodes", unhex(
                                    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", sk, 32) == 0 &&
                                   unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pk, 32) == 0);

    char file[512];
    snprintf(file, sizeof(file), "holo-sig-%d.bin", (int)get_pid());
    char sigfile[512];
    snprintf(sigfile, sizeof(sigfile), "%s.sig", file);

    check("write a file to sign", write_file(file, "holotheca release artifact") == 0);
    check("signing writes a signature", holo_sig_sign_file((const char *)sk, file) == 0);
    check("signature verifies", holo_sig_verify_file((const char *)pk, file) == 0);

    {
        FILE *f = fopen(sigfile, "rb");
        unsigned char bytes[HOLO_SIG_FILE_BYTES + 1];
        size_t read = f == NULL ? 0 : fread(bytes, 1, sizeof(bytes), f);
        if (f != NULL) {
            fclose(f);
        }
        check("signature file is 72 bytes", read == HOLO_SIG_FILE_BYTES);
        check("signature file starts with HOLOSIG1",
              read >= 8 && memcmp(bytes, "HOLOSIG1", 8) == 0);
    }

    {
        unsigned char signature[HOLO_SIG_BYTES];
        check("signature reads back", holo_sig_read(file, signature) == 0);
    }

    /* Tamper the signed content. */
    check("rewrite the signed file", write_file(file, "holotheca release artifacT") == 0);
    check("a changed file is rejected", holo_sig_verify_file((const char *)pk, file) != 0);

    /* Re-sign, then tamper the signature itself. */
    check("re-signing succeeds", holo_sig_sign_file((const char *)sk, file) == 0);
    check("re-signed file verifies", holo_sig_verify_file((const char *)pk, file) == 0);
    {
        FILE *f = fopen(sigfile, "rb+");
        unsigned char byte = 0;
        int ok = f != NULL && fseek(f, HOLO_SIG_MAGIC_BYTES, SEEK_SET) == 0 &&
                 fread(&byte, 1, 1, f) == 1;
        if (f != NULL) {
            fseek(f, HOLO_SIG_MAGIC_BYTES, SEEK_SET);
            byte ^= 0x01;
            ok = ok && fwrite(&byte, 1, 1, f) == 1;
            fclose(f);
        }
        check("a changed signature is rejected", ok && holo_sig_verify_file((const char *)pk, file) != 0);
    }

    /* Wrong key. */
    {
        unsigned char wrong_pk[32];
        memcpy(wrong_pk, pk, 32);
        wrong_pk[0] ^= 0x01;
        check("a wrong public key is rejected",
              holo_sig_verify_file((const char *)wrong_pk, file) != 0);
    }

    /* Missing signature is a failure, never a pass. */
    remove(sigfile);
    check("a missing signature is rejected", holo_sig_verify_file((const char *)pk, file) != 0);

    /* Malformed signature files. */
    check("write a short signature file", write_file(sigfile, "HOLOSIG1") == 0);
    {
        unsigned char signature[HOLO_SIG_BYTES];
        check("a short signature file is rejected", holo_sig_read(file, signature) != 0);
    }
    check("write a signature with a bad magic",
          write_file(sigfile, "NOTASIG1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0);
    {
        unsigned char signature[HOLO_SIG_BYTES];
        check("a bad magic is rejected", holo_sig_read(file, signature) != 0);
    }

    /* NULL arguments. */
    check("signing without a key fails", holo_sig_sign_file(NULL, file) != 0);
    check("verifying without a key fails", holo_sig_verify_file(NULL, file) != 0);
    check("signing a missing file fails", holo_sig_sign_file((const char *)sk, "holo-no-such-file.bin") != 0);

    remove(sigfile);
    remove(file);
    printf("sig tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
