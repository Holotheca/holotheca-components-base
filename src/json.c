/* SPDX-License-Identifier: Apache-2.0 */
#include "holo/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct HoloJsonValue {
    HoloJsonType type;
    union {
        int boolean;
        long long integer;
        struct {
            char *text;
            size_t len;
        } string;
        struct {
            HoloJsonValue **items;
            size_t len;
        } array;
        struct {
            char **keys;
            HoloJsonValue **values;
            size_t len;
        } object;
    } as;
};

struct HoloJson {
    HoloJsonValue *root;
};

typedef struct {
    const char *begin;
    const char *cursor;
    const char *end;
    char *error;
    size_t error_len;
    size_t depth;
    size_t nodes;
} Parser;

static void set_error(Parser *parser, const char *message) {
    if (parser->error == NULL || parser->error_len == 0) {
        return;
    }
    snprintf(parser->error, parser->error_len, "json: %s (offset %zu)",
             message, (size_t)(parser->cursor - parser->begin));
}

static void free_value(HoloJsonValue *value);

static void free_value(HoloJsonValue *value) {
    if (value == NULL) {
        return;
    }
    size_t i;
    switch (value->type) {
    case HOLO_JSON_STRING:
        free(value->as.string.text);
        break;
    case HOLO_JSON_ARRAY:
        for (i = 0; i < value->as.array.len; i++) {
            free_value(value->as.array.items[i]);
        }
        free(value->as.array.items);
        break;
    case HOLO_JSON_OBJECT:
        for (i = 0; i < value->as.object.len; i++) {
            free(value->as.object.keys[i]);
            free_value(value->as.object.values[i]);
        }
        free(value->as.object.keys);
        free(value->as.object.values);
        break;
    default:
        break;
    }
    free(value);
}

static HoloJsonValue *new_value(Parser *parser, HoloJsonType type) {
    if (parser->nodes >= HOLO_JSON_MAX_NODES) {
        set_error(parser, "too many values");
        return NULL;
    }
    HoloJsonValue *value = (HoloJsonValue *)calloc(1, sizeof(HoloJsonValue));
    if (value == NULL) {
        set_error(parser, "out of memory");
        return NULL;
    }
    value->type = type;
    parser->nodes++;
    return value;
}

static void skip_whitespace(Parser *parser) {
    while (parser->cursor < parser->end) {
        char c = *parser->cursor;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            parser->cursor++;
        } else {
            break;
        }
    }
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int read_hex4(Parser *parser, unsigned *out) {
    unsigned value = 0;
    int i;
    if ((size_t)(parser->end - parser->cursor) < 4) {
        set_error(parser, "truncated \\u escape");
        return 0;
    }
    for (i = 0; i < 4; i++) {
        int digit = hex_digit(parser->cursor[i]);
        if (digit < 0) {
            set_error(parser, "invalid \\u escape");
            return 0;
        }
        value = (value << 4) | (unsigned)digit;
    }
    parser->cursor += 4;
    *out = value;
    return 1;
}

static size_t utf8_encode(unsigned codepoint, char out[4]) {
    if (codepoint < 0x80) {
        out[0] = (char)codepoint;
        return 1;
    }
    if (codepoint < 0x800) {
        out[0] = (char)(0xC0 | (codepoint >> 6));
        out[1] = (char)(0x80 | (codepoint & 0x3F));
        return 2;
    }
    if (codepoint < 0x10000) {
        out[0] = (char)(0xE0 | (codepoint >> 12));
        out[1] = (char)(0x80 | ((codepoint >> 6) & 0x3F));
        out[2] = (char)(0x80 | (codepoint & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (codepoint >> 18));
    out[1] = (char)(0x80 | ((codepoint >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((codepoint >> 6) & 0x3F));
    out[3] = (char)(0x80 | (codepoint & 0x3F));
    return 4;
}

/* Parses a string literal into a freshly allocated unescaped buffer. */
static char *parse_string_raw(Parser *parser, size_t *out_len) {
    if (parser->cursor >= parser->end || *parser->cursor != '"') {
        set_error(parser, "expected string");
        return NULL;
    }
    parser->cursor++;
    size_t capacity = 32;
    size_t length = 0;
    char *buffer = (char *)malloc(capacity);
    if (buffer == NULL) {
        set_error(parser, "out of memory");
        return NULL;
    }
    while (parser->cursor < parser->end) {
        unsigned char c = (unsigned char)*parser->cursor++;
        if (c == '"') {
            buffer[length] = '\0';
            *out_len = length;
            return buffer;
        }
        if (c < 0x20) {
            set_error(parser, "control character in string");
            free(buffer);
            return NULL;
        }
        char encoded[4];
        size_t encoded_len = 0;
        if (c == '\\') {
            if (parser->cursor >= parser->end) {
                set_error(parser, "truncated escape");
                free(buffer);
                return NULL;
            }
            char escape = *parser->cursor++;
            switch (escape) {
            case '"': encoded[0] = '"'; encoded_len = 1; break;
            case '\\': encoded[0] = '\\'; encoded_len = 1; break;
            case '/': encoded[0] = '/'; encoded_len = 1; break;
            case 'b': encoded[0] = '\b'; encoded_len = 1; break;
            case 'f': encoded[0] = '\f'; encoded_len = 1; break;
            case 'n': encoded[0] = '\n'; encoded_len = 1; break;
            case 'r': encoded[0] = '\r'; encoded_len = 1; break;
            case 't': encoded[0] = '\t'; encoded_len = 1; break;
            case 'u': {
                unsigned codepoint = 0;
                if (!read_hex4(parser, &codepoint)) {
                    free(buffer);
                    return NULL;
                }
                if (codepoint >= 0xD800 && codepoint <= 0xDBFF) {
                    unsigned low = 0;
                    if ((size_t)(parser->end - parser->cursor) >= 2 &&
                        parser->cursor[0] == '\\' && parser->cursor[1] == 'u') {
                        parser->cursor += 2;
                        if (!read_hex4(parser, &low)) {
                            free(buffer);
                            return NULL;
                        }
                        if (low < 0xDC00 || low > 0xDFFF) {
                            set_error(parser, "invalid surrogate pair");
                            free(buffer);
                            return NULL;
                        }
                        codepoint = 0x10000 + ((codepoint - 0xD800) << 10) +
                                    (low - 0xDC00);
                    } else {
                        set_error(parser, "lone high surrogate");
                        free(buffer);
                        return NULL;
                    }
                } else if (codepoint >= 0xDC00 && codepoint <= 0xDFFF) {
                    set_error(parser, "lone low surrogate");
                    free(buffer);
                    return NULL;
                }
                encoded_len = utf8_encode(codepoint, encoded);
                break;
            }
            default:
                set_error(parser, "invalid escape");
                free(buffer);
                return NULL;
            }
        } else {
            encoded[0] = (char)c;
            encoded_len = 1;
        }
        if (length + encoded_len + 1 > capacity) {
            while (length + encoded_len + 1 > capacity) {
                capacity *= 2;
            }
            char *grown = (char *)realloc(buffer, capacity);
            if (grown == NULL) {
                set_error(parser, "out of memory");
                free(buffer);
                return NULL;
            }
            buffer = grown;
        }
        if (length > HOLO_JSON_MAX_STRING) {
            set_error(parser, "string too long");
            free(buffer);
            return NULL;
        }
        memcpy(buffer + length, encoded, encoded_len);
        length += encoded_len;
    }
    set_error(parser, "unterminated string");
    free(buffer);
    return NULL;
}

static HoloJsonValue *parse_value(Parser *parser);

static HoloJsonValue *parse_object(Parser *parser) {
    HoloJsonValue *object = new_value(parser, HOLO_JSON_OBJECT);
    if (object == NULL) {
        return NULL;
    }
    parser->depth++;
    if (parser->depth > HOLO_JSON_MAX_DEPTH) {
        set_error(parser, "nesting too deep");
        free_value(object);
        parser->depth--;
        return NULL;
    }
    parser->cursor++; /* '{' */
    skip_whitespace(parser);
    if (parser->cursor < parser->end && *parser->cursor == '}') {
        parser->cursor++;
        parser->depth--;
        return object;
    }
    size_t capacity = 0;
    for (;;) {
        skip_whitespace(parser);
        size_t key_len = 0;
        char *key = parse_string_raw(parser, &key_len);
        if (key == NULL) {
            free_value(object);
            parser->depth--;
            return NULL;
        }
        skip_whitespace(parser);
        if (parser->cursor >= parser->end || *parser->cursor != ':') {
            set_error(parser, "expected ':'");
            free(key);
            free_value(object);
            parser->depth--;
            return NULL;
        }
        parser->cursor++;
        HoloJsonValue *value = parse_value(parser);
        if (value == NULL) {
            free(key);
            free_value(object);
            parser->depth--;
            return NULL;
        }
        if (object->as.object.len == capacity) {
            size_t next = capacity == 0 ? 8 : capacity * 2;
            char **keys = (char **)realloc(object->as.object.keys,
                                           next * sizeof(char *));
            if (keys == NULL) {
                set_error(parser, "out of memory");
                free(key);
                free_value(value);
                free_value(object);
                parser->depth--;
                return NULL;
            }
            object->as.object.keys = keys;
            HoloJsonValue **values = (HoloJsonValue **)realloc(
                object->as.object.values, next * sizeof(HoloJsonValue *));
            if (values == NULL) {
                set_error(parser, "out of memory");
                free(key);
                free_value(value);
                free_value(object);
                parser->depth--;
                return NULL;
            }
            object->as.object.values = values;
            capacity = next;
        }
        /* Duplicate keys are rejected: a manifest with two "id" fields is a bug,
         * not a precedence question. */
        size_t i;
        for (i = 0; i < object->as.object.len; i++) {
            if (strcmp(object->as.object.keys[i], key) == 0) {
                set_error(parser, "duplicate object key");
                free(key);
                free_value(value);
                free_value(object);
                parser->depth--;
                return NULL;
            }
        }
        object->as.object.keys[object->as.object.len] = key;
        object->as.object.values[object->as.object.len] = value;
        object->as.object.len++;

        skip_whitespace(parser);
        if (parser->cursor >= parser->end) {
            set_error(parser, "unterminated object");
            free_value(object);
            parser->depth--;
            return NULL;
        }
        if (*parser->cursor == ',') {
            parser->cursor++;
            continue;
        }
        if (*parser->cursor == '}') {
            parser->cursor++;
            parser->depth--;
            return object;
        }
        set_error(parser, "expected ',' or '}'");
        free_value(object);
        parser->depth--;
        return NULL;
    }
}

static HoloJsonValue *parse_array(Parser *parser) {
    HoloJsonValue *array = new_value(parser, HOLO_JSON_ARRAY);
    if (array == NULL) {
        return NULL;
    }
    parser->depth++;
    if (parser->depth > HOLO_JSON_MAX_DEPTH) {
        set_error(parser, "nesting too deep");
        free_value(array);
        parser->depth--;
        return NULL;
    }
    parser->cursor++; /* '[' */
    skip_whitespace(parser);
    if (parser->cursor < parser->end && *parser->cursor == ']') {
        parser->cursor++;
        parser->depth--;
        return array;
    }
    size_t capacity = 0;
    for (;;) {
        HoloJsonValue *item = parse_value(parser);
        if (item == NULL) {
            free_value(array);
            parser->depth--;
            return NULL;
        }
        if (array->as.array.len == capacity) {
            size_t next = capacity == 0 ? 8 : capacity * 2;
            HoloJsonValue **items = (HoloJsonValue **)realloc(
                array->as.array.items, next * sizeof(HoloJsonValue *));
            if (items == NULL) {
                set_error(parser, "out of memory");
                free_value(item);
                free_value(array);
                parser->depth--;
                return NULL;
            }
            array->as.array.items = items;
            capacity = next;
        }
        array->as.array.items[array->as.array.len++] = item;

        skip_whitespace(parser);
        if (parser->cursor >= parser->end) {
            set_error(parser, "unterminated array");
            free_value(array);
            parser->depth--;
            return NULL;
        }
        if (*parser->cursor == ',') {
            parser->cursor++;
            continue;
        }
        if (*parser->cursor == ']') {
            parser->cursor++;
            parser->depth--;
            return array;
        }
        set_error(parser, "expected ',' or ']'");
        free_value(array);
        parser->depth--;
        return NULL;
    }
}

static HoloJsonValue *parse_number(Parser *parser) {
    const char *start = parser->cursor;
    if (parser->cursor < parser->end && *parser->cursor == '-') {
        parser->cursor++;
    }
    int digits = 0;
    while (parser->cursor < parser->end && *parser->cursor >= '0' &&
           *parser->cursor <= '9') {
        parser->cursor++;
        digits++;
    }
    if (digits == 0) {
        set_error(parser, "expected number");
        return NULL;
    }
    if (parser->cursor < parser->end &&
        (*parser->cursor == '.' || *parser->cursor == 'e' ||
         *parser->cursor == 'E')) {
        set_error(parser, "floating point is not supported");
        return NULL;
    }
    size_t length = (size_t)(parser->cursor - start);
    char buffer[32];
    if (length >= sizeof(buffer)) {
        set_error(parser, "number too long");
        return NULL;
    }
    memcpy(buffer, start, length);
    buffer[length] = '\0';
    HoloJsonValue *value = new_value(parser, HOLO_JSON_INTEGER);
    if (value == NULL) {
        return NULL;
    }
    value->as.integer = strtoll(buffer, NULL, 10);
    return value;
}

static int match_literal(Parser *parser, const char *literal) {
    size_t length = strlen(literal);
    if ((size_t)(parser->end - parser->cursor) < length) {
        return 0;
    }
    if (memcmp(parser->cursor, literal, length) != 0) {
        return 0;
    }
    parser->cursor += length;
    return 1;
}

static HoloJsonValue *parse_value(Parser *parser) {
    skip_whitespace(parser);
    if (parser->cursor >= parser->end) {
        set_error(parser, "unexpected end of input");
        return NULL;
    }
    switch (*parser->cursor) {
    case '{':
        return parse_object(parser);
    case '[':
        return parse_array(parser);
    case '"': {
        size_t length = 0;
        char *text = parse_string_raw(parser, &length);
        if (text == NULL) {
            return NULL;
        }
        HoloJsonValue *value = new_value(parser, HOLO_JSON_STRING);
        if (value == NULL) {
            free(text);
            return NULL;
        }
        value->as.string.text = text;
        value->as.string.len = length;
        return value;
    }
    case 't': {
        if (!match_literal(parser, "true")) {
            set_error(parser, "invalid literal");
            return NULL;
        }
        HoloJsonValue *value = new_value(parser, HOLO_JSON_BOOL);
        if (value != NULL) {
            value->as.boolean = 1;
        }
        return value;
    }
    case 'f': {
        if (!match_literal(parser, "false")) {
            set_error(parser, "invalid literal");
            return NULL;
        }
        HoloJsonValue *value = new_value(parser, HOLO_JSON_BOOL);
        if (value != NULL) {
            value->as.boolean = 0;
        }
        return value;
    }
    case 'n': {
        if (!match_literal(parser, "null")) {
            set_error(parser, "invalid literal");
            return NULL;
        }
        return new_value(parser, HOLO_JSON_NULL);
    }
    default:
        break;
    }
    return parse_number(parser);
}

HoloJson *holo_json_parse(const char *text, size_t len, char *error,
                          size_t error_len) {
    if (error != NULL && error_len > 0) {
        error[0] = '\0';
    }
    if (text == NULL) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "json: null input");
        }
        return NULL;
    }
    Parser parser;
    parser.begin = text;
    parser.cursor = text;
    parser.end = text + len;
    /* RFC 8259 allows ignoring a leading UTF-8 BOM; Windows editors write one. */
    if (len >= 3 && (unsigned char)text[0] == 0xEF &&
        (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF) {
        parser.cursor = text + 3;
    }
    parser.error = error;
    parser.error_len = error_len;
    parser.depth = 0;
    parser.nodes = 0;

    HoloJsonValue *root = parse_value(&parser);
    if (root == NULL) {
        return NULL;
    }
    skip_whitespace(&parser);
    if (parser.cursor != parser.end) {
        set_error(&parser, "trailing bytes after value");
        free_value(root);
        return NULL;
    }
    HoloJson *document = (HoloJson *)calloc(1, sizeof(HoloJson));
    if (document == NULL) {
        free_value(root);
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "json: out of memory");
        }
        return NULL;
    }
    document->root = root;
    return document;
}

void holo_json_free(HoloJson *document) {
    if (document == NULL) {
        return;
    }
    free_value(document->root);
    free(document);
}

const HoloJsonValue *holo_json_root(const HoloJson *document) {
    return document == NULL ? NULL : document->root;
}

HoloJsonType holo_json_type(const HoloJsonValue *value) {
    return value == NULL ? HOLO_JSON_NULL : value->type;
}

int holo_json_get_integer(const HoloJsonValue *value, long long *out) {
    if (value == NULL || out == NULL || value->type != HOLO_JSON_INTEGER) {
        return 0;
    }
    *out = value->as.integer;
    return 1;
}

int holo_json_get_bool(const HoloJsonValue *value, int *out) {
    if (value == NULL || out == NULL || value->type != HOLO_JSON_BOOL) {
        return 0;
    }
    *out = value->as.boolean;
    return 1;
}

const char *holo_json_get_string(const HoloJsonValue *value, size_t *len) {
    if (value == NULL || value->type != HOLO_JSON_STRING) {
        return NULL;
    }
    if (len != NULL) {
        *len = value->as.string.len;
    }
    return value->as.string.text;
}

size_t holo_json_size(const HoloJsonValue *value) {
    if (value == NULL) {
        return 0;
    }
    if (value->type == HOLO_JSON_ARRAY) {
        return value->as.array.len;
    }
    if (value->type == HOLO_JSON_OBJECT) {
        return value->as.object.len;
    }
    return 0;
}

const HoloJsonValue *holo_json_at(const HoloJsonValue *value, size_t index) {
    if (value == NULL) {
        return NULL;
    }
    if (value->type == HOLO_JSON_ARRAY && index < value->as.array.len) {
        return value->as.array.items[index];
    }
    if (value->type == HOLO_JSON_OBJECT && index < value->as.object.len) {
        return value->as.object.values[index];
    }
    return NULL;
}

const char *holo_json_key(const HoloJsonValue *value, size_t index) {
    if (value == NULL || value->type != HOLO_JSON_OBJECT ||
        index >= value->as.object.len) {
        return NULL;
    }
    return value->as.object.keys[index];
}

const HoloJsonValue *holo_json_get(const HoloJsonValue *value,
                                   const char *key) {
    if (value == NULL || key == NULL || value->type != HOLO_JSON_OBJECT) {
        return NULL;
    }
    size_t i;
    for (i = 0; i < value->as.object.len; i++) {
        if (strcmp(value->as.object.keys[i], key) == 0) {
            return value->as.object.values[i];
        }
    }
    return NULL;
}
