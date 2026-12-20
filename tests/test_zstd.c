/* SPDX-License-Identifier: Apache-2.0 */
/* holo-zstd smoke test: the vendored library must compress and round-trip. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zstd.h>

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

int main(void) {
    char source[4096];
    for (size_t i = 0; i < sizeof(source); i++) {
        source[i] = (char)('a' + (int)(i % 5));
    }
    size_t bound = ZSTD_compressBound(sizeof(source));
    char *packed = (char *)malloc(bound);
    char *back = (char *)malloc(sizeof(source));
    check("allocate the scratch buffers", packed != NULL && back != NULL);
    if (packed != NULL && back != NULL) {
        size_t written = ZSTD_compress(packed, bound, source, sizeof(source), 3);
        check("zstd compresses without error", !ZSTD_isError(written));
        check("repetitive input gets smaller", written < sizeof(source));
        size_t restored = ZSTD_decompress(back, sizeof(source), packed, written);
        check("zstd decompresses to the original length",
              !ZSTD_isError(restored) && restored == sizeof(source));
        check("the round trip is byte-identical",
              memcmp(back, source, sizeof(source)) == 0);
    }
    free(packed);
    free(back);
    printf("zstd tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
