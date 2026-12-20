#include <stdio.h>
#include <string.h>

#include "holo/ed25519.h"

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
    size_t hex_len = strlen(hex);
    if (hex_len != out_len * 2) {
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

/* RFC 8032 section 7.1 test vectors. */
static const char *TEST1_SK =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
static const char *TEST1_PK =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
static const char *TEST1_SIG =
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

static const char *TEST2_SK =
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
static const char *TEST2_PK =
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
static const char *TEST2_SIG =
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";
static const unsigned char TEST2_MSG[] = {0x72};

static const char *TEST3_SK =
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
static const char *TEST3_PK =
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
static const char *TEST3_SIG =
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
    "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";
static const unsigned char TEST3_MSG[] = {0xaf, 0x82};

int main(void) {
    unsigned char sk[32];
    unsigned char pk[32];
    unsigned char sig[64];
    unsigned char produced[64];
    unsigned char expected[64];

    check("test 1 keys decode", unhex(TEST1_SK, sk, 32) == 0 &&
                                   unhex(TEST1_PK, pk, 32) == 0 &&
                                   unhex(TEST1_SIG, expected, 64) == 0);
    check("test 1 sign matches the vector",
          holo_ed25519_sign(sk, NULL, 0, produced) == 0 &&
              memcmp(produced, expected, 64) == 0);
    check("test 1 verify accepts the vector",
          holo_ed25519_verify(pk, NULL, 0, expected) == 0);

    check("test 2 keys decode", unhex(TEST2_SK, sk, 32) == 0 &&
                                   unhex(TEST2_PK, pk, 32) == 0 &&
                                   unhex(TEST2_SIG, expected, 64) == 0);
    check("test 2 sign matches the vector",
          holo_ed25519_sign(sk, TEST2_MSG, sizeof(TEST2_MSG), produced) == 0 &&
              memcmp(produced, expected, 64) == 0);
    check("test 2 verify accepts the vector",
          holo_ed25519_verify(pk, TEST2_MSG, sizeof(TEST2_MSG), expected) == 0);

    check("test 3 keys decode", unhex(TEST3_SK, sk, 32) == 0 &&
                                   unhex(TEST3_PK, pk, 32) == 0 &&
                                   unhex(TEST3_SIG, expected, 64) == 0);
    check("test 3 sign matches the vector",
          holo_ed25519_sign(sk, TEST3_MSG, sizeof(TEST3_MSG), produced) == 0 &&
              memcmp(produced, expected, 64) == 0);
    check("test 3 verify accepts the vector",
          holo_ed25519_verify(pk, TEST3_MSG, sizeof(TEST3_MSG), expected) == 0);

    /* Negative paths. */
    {
        unsigned char message[2] = {0xaf, 0x83};
        check("a changed message is rejected",
              holo_ed25519_verify(pk, message, sizeof(message), expected) != 0);
    }
    {
        unsigned char tampered[64];
        memcpy(tampered, expected, 64);
        tampered[0] ^= 0x01;
        check("a changed signature is rejected",
              holo_ed25519_verify(pk, TEST3_MSG, sizeof(TEST3_MSG), tampered) != 0);
    }
    {
        unsigned char wrong_pk[32];
        memcpy(wrong_pk, pk, 32);
        wrong_pk[0] ^= 0x01;
        check("a changed public key is rejected",
              holo_ed25519_verify(wrong_pk, TEST3_MSG, sizeof(TEST3_MSG), expected) != 0);
    }
    check("verifying without a key fails",
          holo_ed25519_verify(NULL, TEST3_MSG, sizeof(TEST3_MSG), expected) != 0);
    check("verifying without a signature fails",
          holo_ed25519_verify(pk, TEST3_MSG, sizeof(TEST3_MSG), NULL) != 0);
    check("signing without a key fails", holo_ed25519_sign(NULL, NULL, 0, produced) != 0);
    check("signing without an output fails", holo_ed25519_sign(sk, NULL, 0, NULL) != 0);

    /* Public key derivation. */
    check("public key is derived from the seed",
          holo_ed25519_public_key(sk, produced) == 0 && memcmp(produced, pk, 32) == 0);
    check("public key derivation without a key fails",
          holo_ed25519_public_key(NULL, produced) != 0);

    /* A 1024-byte message round-trips (RFC 8032's long-message vector is
     * key-specific, so this checks sign/verify agreement instead). */
    {
        unsigned char big[1024];
        for (size_t i = 0; i < sizeof(big); i++) {
            big[i] = (unsigned char)(i & 0xFF);
        }
        check("1024-byte message signs", holo_ed25519_sign(sk, big, sizeof(big), produced) == 0);
        check("1024-byte message verifies",
              holo_ed25519_verify(pk, big, sizeof(big), produced) == 0);
        big[1023] ^= 0x01;
        check("1024-byte message tamper is rejected",
              holo_ed25519_verify(pk, big, sizeof(big), produced) != 0);
    }

    printf("ed25519 tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
