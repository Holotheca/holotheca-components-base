/* SPDX-License-Identifier: Apache-2.0 */
/* holo-json 自测：解析、类型、转义、实数、拒绝规则（重复键/尾随字节/深度）。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "holo/json.h"

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

/* Parses and returns the root, or NULL; keeps the document alive via *out. */
static const HoloJsonValue *parse_ok(const char *text, HoloJson **out) {
    char error[256];
    HoloJson *document = holo_json_parse(text, strlen(text), error, sizeof(error));
    if (document == NULL) {
        printf("  unexpected parse error: %s\n", error);
        *out = NULL;
        return NULL;
    }
    *out = document;
    return holo_json_root(document);
}

static int parse_fails(const char *text, const char *expected_fragment) {
    char error[256];
    HoloJson *document = holo_json_parse(text, strlen(text), error, sizeof(error));
    if (document != NULL) {
        holo_json_free(document);
        printf("  expected failure but parsed: %s\n", text);
        return 0;
    }
    if (expected_fragment != NULL && strstr(error, expected_fragment) == NULL) {
        printf("  error did not mention '%s': %s\n", expected_fragment, error);
        return 0;
    }
    return 1;
}

int main(void) {
    HoloJson *document = NULL;
    const HoloJsonValue *root = NULL;

    /* 1) plain object */
    root = parse_ok("{\"id\":\"driver-paged\",\"abi\":1}", &document);
    check("parses an object", root != NULL);
    if (root != NULL) {
        size_t length = 0;
        const char *id = holo_json_get_string(holo_json_get(root, "id"), &length);
        long long abi = 0;
        check("string field", id != NULL && strcmp(id, "driver-paged") == 0);
        check("string length", length == strlen("driver-paged"));
        check("integer field",
              holo_json_get_integer(holo_json_get(root, "abi"), &abi) && abi == 1);
        check("missing key is NULL", holo_json_get(root, "nope") == NULL);
        check("type mismatch returns 0",
              holo_json_get_integer(holo_json_get(root, "id"), &abi) == 0);
        check("get on non-object is NULL", holo_json_get(holo_json_get(root, "id"), "x") == NULL);
    }
    holo_json_free(document);

    /* 6b) real numbers (fraction / exponent) and type separation */
    root = parse_ok("{\"a\":1.5,\"b\":-1.25e2,\"c\":2e-1,\"d\":3,\"e\":0.0}", &document);
    if (root != NULL) {
        double a = 0, b = 0, c = 0, e = 0;
        long long d = 0;
        check("fraction is REAL", holo_json_type(holo_json_get(root, "a")) == HOLO_JSON_REAL &&
              holo_json_get_real(holo_json_get(root, "a"), &a) && a == 1.5);
        check("signed exponent is REAL", holo_json_get_real(holo_json_get(root, "b"), &b) &&
              b == -125.0);
        check("negative fraction exponent is REAL", holo_json_get_real(holo_json_get(root, "c"), &c) &&
              c == 0.2);
        check("integer stays INTEGER", holo_json_type(holo_json_get(root, "d")) == HOLO_JSON_INTEGER &&
              holo_json_get_integer(holo_json_get(root, "d"), &d) && d == 3);
        check("zero with fraction is REAL", holo_json_get_real(holo_json_get(root, "e"), &e) && e == 0.0);
        check("real accessor rejects integer", holo_json_get_real(holo_json_get(root, "d"), &e) == 0);
    }
    else {
        check("fraction is REAL", 0);
        check("signed exponent is REAL", 0);
        check("negative fraction exponent is REAL", 0);
        check("integer stays INTEGER", 0);
        check("zero with fraction is REAL", 0);
        check("real accessor rejects integer", 0);
    }
    holo_json_free(document);

    /* 6c) compact serialization preserves nested values and object key order */
    const char *serialized_text = "{\"a\":[1,true,null,\"x\\n\"],\"o\":{\"k\":2}}";
    root = parse_ok(serialized_text, &document);
    if (root != NULL) {
        size_t length = 0;
        char *serialized = holo_json_stringify(root, &length);
        check("stringify nested value matches compact JSON",
              serialized != NULL && length == strlen(serialized_text) &&
              memcmp(serialized, serialized_text, length) == 0);
        free(serialized);
    }
    else {
        check("stringify nested value matches compact JSON", 0);
    }
    holo_json_free(document);

    /* 2) escapes */
    root = parse_ok("{\"s\":\"a\\\"b\\\\c\\/d\\n\\t\\u0041\\u4e2d\"}", &document);
    check("parses escapes", root != NULL);
    if (root != NULL) {
        size_t length = 0;
        const char *text = holo_json_get_string(holo_json_get(root, "s"), &length);
        const char *expected = "a\"b\\c/d\n\tA\xE4\xB8\xAD";
        check("unescaped value matches",
              text != NULL && length == strlen(expected) &&
                  memcmp(text, expected, length) == 0);
    }
    holo_json_free(document);

    /* 3) nesting + arrays */
    root = parse_ok("{\"a\":{\"b\":[10,20,30]}}", &document);
    if (root != NULL) {
        const HoloJsonValue *array = holo_json_get(holo_json_get(root, "a"), "b");
        long long second = 0;
        check("nested array size", holo_json_size(array) == 3);
        check("array element",
              holo_json_get_integer(holo_json_at(array, 1), &second) && second == 20);
        check("array out of range is NULL", holo_json_at(array, 3) == NULL);
        check("key of array is NULL", holo_json_key(array, 0) == NULL);
    }
    else {
        check("nested array size", 0);
        check("array element", 0);
        check("array out of range is NULL", 0);
        check("key of array is NULL", 0);
    }
    holo_json_free(document);

    /* 4) literals and empty containers */
    root = parse_ok("{\"t\":true,\"f\":false,\"n\":null,\"o\":{},\"a\":[]}", &document);
    if (root != NULL) {
        int flag = -1;
        check("bool true", holo_json_get_bool(holo_json_get(root, "t"), &flag) && flag == 1);
        check("bool false", holo_json_get_bool(holo_json_get(root, "f"), &flag) && flag == 0);
        check("null type", holo_json_type(holo_json_get(root, "n")) == HOLO_JSON_NULL);
        check("empty object", holo_json_size(holo_json_get(root, "o")) == 0);
        check("empty array", holo_json_size(holo_json_get(root, "a")) == 0);
    }
    else {
        check("bool true", 0);
        check("bool false", 0);
        check("null type", 0);
        check("empty object", 0);
        check("empty array", 0);
    }
    holo_json_free(document);

    /* 5) object iteration */
    root = parse_ok("{\"k1\":\"v1\",\"k2\":\"v2\"}", &document);
    if (root != NULL) {
        check("object size", holo_json_size(root) == 2);
        check("object key by index",
              holo_json_key(root, 0) != NULL && strcmp(holo_json_key(root, 0), "k1") == 0);
    }
    else {
        check("object size", 0);
        check("object key by index", 0);
    }
    holo_json_free(document);

    /* 6) big integer */
    root = parse_ok("{\"n\":9223372036854775807}", &document);
    if (root != NULL) {
        long long value = 0;
        check("64-bit integer round-trips",
              holo_json_get_integer(holo_json_get(root, "n"), &value) &&
                  value == 9223372036854775807LL);
    }
    else {
        check("64-bit integer round-trips", 0);
    }
    holo_json_free(document);

    /* 7) surrogate pair */
    root = parse_ok("{\"e\":\"\\uD83D\\uDE00\"}", &document);
    if (root != NULL) {
        size_t length = 0;
        const char *text = holo_json_get_string(holo_json_get(root, "e"), &length);
        check("surrogate pair encodes to UTF-8",
              text != NULL && length == 4 &&
                  memcmp(text, "\xF0\x9F\x98\x80", 4) == 0);
    }
    else {
        check("surrogate pair encodes to UTF-8", 0);
    }
    holo_json_free(document);

    /* 8) rejections */
    check("rejects trailing bytes", parse_fails("{\"a\":1} x", "trailing"));
    check("rejects unterminated string", parse_fails("{\"a\":\"x}", "unterminated"));
    check("rejects duplicate key", parse_fails("{\"a\":1,\"a\":2}", "duplicate"));
    check("rejects float overflow", parse_fails("{\"a\":1e400}", "out of range"));
    check("rejects trailing decimal point", parse_fails("{\"a\":1.}", "decimal point"));
    check("rejects exponent without digits", parse_fails("{\"a\":1e}", "exponent"));
    check("rejects invalid escape", parse_fails("{\"a\":\"\\q\"}", "invalid escape"));
    check("rejects lone surrogate", parse_fails("{\"a\":\"\\uD800\"}", "surrogate"));
    check("rejects control character",
          parse_fails("{\"a\":\"\x01\"}", "control character"));
    check("rejects missing colon", parse_fails("{\"a\" 1}", "':'"));
    check("rejects unterminated array", parse_fails("[1,2", "unterminated"));
    check("rejects empty input", parse_fails("", "unexpected end"));
    check("rejects NULL input",
          holo_json_parse(NULL, 0, NULL, 0) == NULL);
    check("rejects deep nesting",
          parse_fails("[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
                      "nesting"));

    {
        const char *with_bom = "\xEF\xBB\xBF{\"a\":1}";
        char bom_error[256];
        HoloJson *document = holo_json_parse(with_bom, strlen(with_bom),
                                             bom_error, sizeof(bom_error));
        check("accepts a leading UTF-8 BOM", document != NULL);
        if (document != NULL) {
            long long value = 0;
            check("parses fields after the BOM",
                  holo_json_get_integer(
                      holo_json_get(holo_json_root(document), "a"), &value) &&
                      value == 1);
            holo_json_free(document);
        }
    }

    if (failures != 0) {
        printf("json tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("json tests: ok\n");
    return 0;
}
