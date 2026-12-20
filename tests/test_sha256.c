/* SPDX-License-Identifier: Apache-2.0 */
/* holo-sha256 自测：FIPS 180-4 标准向量 + 分块边界。 */
#include <stdio.h>
#include <string.h>

#include "holo/sha256.h"

static int failures = 0;

static void check_hex(const char *name, const char *input, size_t len,
                      const char *expected) {
    char actual[65];
    holo_sha256_hex(input, len, actual);
    if (strcmp(actual, expected) == 0) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n  expected %s\n  actual   %s\n", name, expected, actual);
        failures++;
    }
}

static void check_repeated(const char *name, size_t count, const char *expected) {
    static char buffer[1024];
    if (count > sizeof(buffer)) {
        return;
    }
    memset(buffer, 'a', count);
    check_hex(name, buffer, count, expected);
}

int main(void) {
    /* FIPS 180-4 / RFC 6234 test vectors. */
    check_hex("empty string", "", 0,
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check_hex("abc", "abc", 3,
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check_hex("448-bit message",
              "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    /* Padding boundaries: 55/56 bytes split the length field; 63/64/65 the block. */
    check_repeated("55 bytes", 55,
                   "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
    check_repeated("56 bytes", 56,
                   "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
    check_repeated("63 bytes", 63,
                   "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34");
    check_repeated("64 bytes", 64,
                   "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
    check_repeated("65 bytes", 65,
                   "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0");

    {
        static char million[1000000];
        memset(million, 'a', sizeof(million));
        check_hex("one million a", million, sizeof(million),
                  "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    if (failures != 0) {
        printf("sha256 tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("sha256 tests: ok\n");
    return 0;
}
