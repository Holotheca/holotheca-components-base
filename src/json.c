/* SPDX-License-Identifier: Apache-2.0 */
#include "holo/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

struct HoloJsonValue {
    HoloJsonType type;
    union {
        int boolean;
        long long integer;
        double real;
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
    if (parser->cursor >= parser->end) {
        set_error(parser, "expected number");
        return NULL;
    }
    if (*parser->cursor == '0') {
        parser->cursor++;
    } else if (*parser->cursor >= '1' && *parser->cursor <= '9') {
        while (parser->cursor < parser->end && *parser->cursor >= '0' &&
               *parser->cursor <= '9')
            parser->cursor++;
    } else {
        set_error(parser, "expected number");
        return NULL;
    }
    int is_real = 0;
    if (parser->cursor < parser->end && *parser->cursor == '.') {
        is_real = 1;
        parser->cursor++;
        if (parser->cursor >= parser->end ||
            *parser->cursor < '0' || *parser->cursor > '9') {
            set_error(parser, "expected digit after decimal point");
            return NULL;
        }
        while (parser->cursor < parser->end && *parser->cursor >= '0' &&
               *parser->cursor <= '9')
            parser->cursor++;
    }
    if (parser->cursor < parser->end &&
        (*parser->cursor == 'e' || *parser->cursor == 'E')) {
        is_real = 1;
        parser->cursor++;
        if (parser->cursor < parser->end &&
            (*parser->cursor == '+' || *parser->cursor == '-'))
            parser->cursor++;
        if (parser->cursor >= parser->end ||
            *parser->cursor < '0' || *parser->cursor > '9') {
            set_error(parser, "expected exponent digits");
            return NULL;
        }
        while (parser->cursor < parser->end && *parser->cursor >= '0' &&
               *parser->cursor <= '9')
            parser->cursor++;
    }
    size_t length = (size_t)(parser->cursor - start);
    char buffer[128];
    if (length >= sizeof(buffer)) {
        set_error(parser, "number too long");
        return NULL;
    }
    memcpy(buffer, start, length);
    buffer[length] = '\0';
    HoloJsonValue *value = new_value(parser, is_real ? HOLO_JSON_REAL
                                                     : HOLO_JSON_INTEGER);
    if (value == NULL) {
        return NULL;
    }
    if (is_real) {
        double real = strtod(buffer, NULL);
        if (!isfinite(real)) {
            free(value);
            set_error(parser, "number is out of range");
            return NULL;
        }
        value->as.real = real;
    } else {
        value->as.integer = strtoll(buffer, NULL, 10);
    }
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

int holo_json_get_real(const HoloJsonValue *value, double *out) {
    if (value == NULL || out == NULL || value->type != HOLO_JSON_REAL) {
        return 0;
    }
    *out = value->as.real;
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

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} JsonOut;

static int jout_reserve(JsonOut *out, size_t extra) {
    if (extra > (size_t)-1 - out->len - 1) return 0;
    size_t need = out->len + extra + 1;
    if (need <= out->cap) return 1;
    size_t cap = out->cap ? out->cap : 64;
    while (cap < need) {
        if (cap > ((size_t)-1) / 2) { cap = need; break; }
        cap *= 2;
    }
    char *grown = (char *)realloc(out->data, cap);
    if (grown == NULL) return 0;
    out->data = grown;
    out->cap = cap;
    return 1;
}

static int jout_append(JsonOut *out, const char *text, size_t len) {
    if (!jout_reserve(out, len)) return 0;
    if (len) memcpy(out->data + out->len, text, len);
    out->len += len;
    out->data[out->len] = '\0';
    return 1;
}

static int jout_char(JsonOut *out, char c) {
    return jout_append(out, &c, 1);
}

static int json_escape(JsonOut *out, const char *text, size_t len) {
    if (!jout_char(out, '"')) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)text[i];
        const char *escaped = NULL;
        char unicode[7];
        switch (c) {
        case '"': escaped = "\\\""; break;
        case '\\': escaped = "\\\\"; break;
        case '\b': escaped = "\\b"; break;
        case '\f': escaped = "\\f"; break;
        case '\n': escaped = "\\n"; break;
        case '\r': escaped = "\\r"; break;
        case '\t': escaped = "\\t"; break;
        default:
            if (c < 0x20) {
                snprintf(unicode, sizeof(unicode), "\\u%04x", c);
                escaped = unicode;
            }
            break;
        }
        if (escaped != NULL) {
            if (!jout_append(out, escaped, strlen(escaped))) return 0;
        } else if (!jout_char(out, (char)c)) {
            return 0;
        }
    }
    return jout_char(out, '"');
}

static int json_write_value(JsonOut *out, const HoloJsonValue *value) {
    if (value == NULL) return jout_append(out, "null", 4);
    char number[64];
    switch (value->type) {
    case HOLO_JSON_NULL:
        return jout_append(out, "null", 4);
    case HOLO_JSON_BOOL:
        return jout_append(out, value->as.boolean ? "true" : "false",
                           value->as.boolean ? 4 : 5);
    case HOLO_JSON_INTEGER:
        snprintf(number, sizeof(number), "%lld", value->as.integer);
        return jout_append(out, number, strlen(number));
    case HOLO_JSON_REAL:
        if (!isfinite(value->as.real))
            return jout_append(out, "null", 4);
        snprintf(number, sizeof(number), "%.17g", value->as.real);
        return jout_append(out, number, strlen(number));
    case HOLO_JSON_STRING:
        return json_escape(out, value->as.string.text, value->as.string.len);
    case HOLO_JSON_ARRAY:
        if (!jout_char(out, '[')) return 0;
        for (size_t i = 0; i < value->as.array.len; i++) {
            if (i > 0 && !jout_char(out, ',')) return 0;
            if (!json_write_value(out, value->as.array.items[i])) return 0;
        }
        return jout_char(out, ']');
    case HOLO_JSON_OBJECT:
        if (!jout_char(out, '{')) return 0;
        for (size_t i = 0; i < value->as.object.len; i++) {
            if (i > 0 && !jout_char(out, ',')) return 0;
            if (!json_escape(out, value->as.object.keys[i],
                             strlen(value->as.object.keys[i])) ||
                !jout_char(out, ':') ||
                !json_write_value(out, value->as.object.values[i]))
                return 0;
        }
        return jout_char(out, '}');
    }
    return 0;
}

char *holo_json_stringify(const HoloJsonValue *value, size_t *len) {
    JsonOut out;
    memset(&out, 0, sizeof(out));
    if (!json_write_value(&out, value)) {
        free(out.data);
        return NULL;
    }
    if (len != NULL) *len = out.len;
    return out.data;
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
