/* SPDX-License-Identifier: Apache-2.0 */
/* holo-query SQL parser: read-only SELECT subset with expressions, joins,
 * grouping, ordering and bounded pagination.  AST is arena-owned. */
#include "query_internal.h"

#include <ctype.h>
#include <stdlib.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    TK_EOF = 0,
    TK_IDENT,
    TK_NUMBER,
    TK_STRING,
    TK_BLOB,
    TK_PUNCT,
    TK_OP
} TkKind;

typedef struct Token {
    TkKind kind;
    const char *start;   /* source slice */
    size_t len;
    char *text;          /* unescaped string or quoted identifier */
    int op;              /* punctuation / operator char code */
    long long ival;
    double rval;
    int is_real;
} Token;

typedef struct Parser {
    const char *sql;
    size_t len;
    size_t pos;
    Token tok;
    HqArena *arena;
    char *error;
    size_t error_len;
} Parser;

static void perr(Parser *p, const char *message) {
    if (p->error != NULL && p->error_len > 0) {
        if (p->error[0] == '\0')
            snprintf(p->error, p->error_len, "%s at byte %lu", message,
                     (unsigned long)p->pos);
    }
}

static int ci_equal_n(const char *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca < 0x80) ca = (unsigned char)tolower(ca);
        if (cb < 0x80) cb = (unsigned char)tolower(cb);
        if (ca != cb) return 0;
    }
    return 1;
}

static int tok_kw(const Token *t, const char *kw) {
    return t->kind == TK_IDENT && ci_equal_n(t->start, t->len, kw);
}

static int tok_punct(const Token *t, int c) {
    return t->kind == TK_PUNCT && t->op == c;
}

static int ident_char(unsigned char c, int first) {
    (void)first;
    if (c >= 0x80) return 1;
    if (isalnum(c) || c == '_' || c == '$') return 1;
    return 0;
}

static int lex_more(Parser *p, Token *t) {
    memset(t, 0, sizeof(*t));
    for (;;) {
        while (p->pos < p->len && isspace((unsigned char)p->sql[p->pos]))
            p->pos++;
        if (p->pos + 1 < p->len && p->sql[p->pos] == '-' &&
            p->sql[p->pos + 1] == '-') {
            p->pos += 2;
            while (p->pos < p->len && p->sql[p->pos] != '\n') p->pos++;
            continue;
        }
        if (p->pos + 1 < p->len && p->sql[p->pos] == '/' &&
            p->sql[p->pos + 1] == '*') {
            p->pos += 2;
            while (p->pos + 1 < p->len &&
                   !(p->sql[p->pos] == '*' && p->sql[p->pos + 1] == '/'))
                p->pos++;
            if (p->pos + 1 >= p->len) {
                perr(p, "unterminated block comment");
                return -1;
            }
            p->pos += 2;
            continue;
        }
        break;
    }
    if (p->pos >= p->len) {
        t->kind = TK_EOF;
        return 0;
    }
    unsigned char c = (unsigned char)p->sql[p->pos];
    if ((c == 'x' || c == 'X') && p->pos + 1 < p->len && p->sql[p->pos + 1] == '\'') {
        size_t start = p->pos;
        p->pos += 2;
        size_t digits = 0;
        while (p->pos < p->len && p->sql[p->pos] != '\'') {
            unsigned char h = (unsigned char)p->sql[p->pos];
            if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F'))) {
                perr(p, "invalid hexadecimal digit in blob literal");
                return -1;
            }
            digits++;
            p->pos++;
        }
        if (p->pos >= p->len) { perr(p, "unterminated blob literal"); return -1; }
        if ((digits & 1) != 0) { perr(p, "blob literal requires an even number of hex digits"); return -1; }
        size_t nbytes = digits / 2;
        unsigned char *buf = (unsigned char *)hq_arena_alloc(p->arena, nbytes ? nbytes : 1);
        if (buf == NULL) { perr(p, "out of memory"); return -1; }
        for (size_t i = 0; i < nbytes; i++) {
            unsigned char a = (unsigned char)p->sql[start + 2 + i * 2];
            unsigned char b = (unsigned char)p->sql[start + 3 + i * 2];
            int hi = a >= '0' && a <= '9' ? a - '0' : (tolower(a) - 'a' + 10);
            int lo = b >= '0' && b <= '9' ? b - '0' : (tolower(b) - 'a' + 10);
            buf[i] = (unsigned char)((hi << 4) | lo);
        }
        p->pos++; /* closing quote */
        t->kind = TK_BLOB;
        t->text = (char *)buf;
        t->start = p->sql + start;
        t->len = nbytes;
        return 0;
    }
    if (c == '\'') {
        size_t start = p->pos++;
        size_t cap = 32, used = 0;
        char *buf = (char *)hq_arena_alloc(p->arena, cap);
        if (buf == NULL) { perr(p, "out of memory"); return -1; }
        int closed = 0;
        while (p->pos < p->len) {
            char ch = p->sql[p->pos++];
            if (ch == '\'') {
                if (p->pos < p->len && p->sql[p->pos] == '\'') {
                    p->pos++;
                    ch = '\'';
                } else {
                    closed = 1;
                    break;
                }
            }
            if (used + 2 > cap) {
                size_t next = cap * 2;
                char *grown = (char *)hq_arena_alloc(p->arena, next);
                if (grown == NULL) { perr(p, "out of memory"); return -1; }
                memcpy(grown, buf, used);
                buf = grown;
                cap = next;
            }
            buf[used++] = ch;
        }
        if (!closed) { perr(p, "unterminated string literal"); return -1; }
        buf[used] = '\0';
        t->kind = TK_STRING;
        t->text = buf;
        t->start = p->sql + start;
        t->len = used;
        return 0;
    }
    if (c == '"' || c == '`') {
        char quote = (char)c;
        size_t start = p->pos++;
        size_t cap = 32, used = 0;
        char *buf = (char *)hq_arena_alloc(p->arena, cap);
        if (buf == NULL) { perr(p, "out of memory"); return -1; }
        int closed = 0;
        while (p->pos < p->len) {
            char ch = p->sql[p->pos++];
            if (ch == quote) {
                if (p->pos < p->len && p->sql[p->pos] == quote) {
                    p->pos++;
                    ch = quote;
                } else { closed = 1; break; }
            }
            if (used + 2 > cap) {
                size_t next = cap * 2;
                char *grown = (char *)hq_arena_alloc(p->arena, next);
                if (grown == NULL) { perr(p, "out of memory"); return -1; }
                memcpy(grown, buf, used);
                buf = grown; cap = next;
            }
            buf[used++] = ch;
        }
        if (!closed) { perr(p, "unterminated quoted identifier"); return -1; }
        buf[used] = '\0';
        t->kind = TK_IDENT;
        t->text = buf;
        t->start = p->sql + start;
        t->len = used;
        return 0;
    }
    if (isdigit(c) || (c == '.' && p->pos + 1 < p->len &&
                       isdigit((unsigned char)p->sql[p->pos + 1]))) {
        size_t start = p->pos;
        int real = 0;
        if (c == '0' && p->pos + 1 < p->len &&
            (p->sql[p->pos + 1] == 'x' || p->sql[p->pos + 1] == 'X')) {
            p->pos += 2;
            while (p->pos < p->len && isxdigit((unsigned char)p->sql[p->pos]))
                p->pos++;
            if (p->pos == start + 2 || (p->pos < p->len && ident_char((unsigned char)p->sql[p->pos], 0))) {
                perr(p, "invalid hexadecimal integer");
                return -1;
            }
            errno = 0;
            unsigned long long uv = strtoull(p->sql + start + 2, NULL, 16);
            if (errno == ERANGE) { perr(p, "integer literal out of range"); return -1; }
            t->kind = TK_NUMBER;
            t->start = p->sql + start;
            t->len = p->pos - start;
            t->ival = (long long)uv;
            t->is_real = 0;
            return 0;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->sql[p->pos])) p->pos++;
        if (p->pos < p->len && p->sql[p->pos] == '.') {
            real = 1; p->pos++;
            while (p->pos < p->len && isdigit((unsigned char)p->sql[p->pos])) p->pos++;
        }
        if (p->pos < p->len && (p->sql[p->pos] == 'e' || p->sql[p->pos] == 'E')) {
            size_t save = p->pos++;
            if (p->pos < p->len && (p->sql[p->pos] == '+' || p->sql[p->pos] == '-')) p->pos++;
            if (p->pos >= p->len || !isdigit((unsigned char)p->sql[p->pos])) {
                p->pos = save;
            } else {
                real = 1;
                while (p->pos < p->len && isdigit((unsigned char)p->sql[p->pos])) p->pos++;
            }
        }
        if (p->pos < p->len && ident_char((unsigned char)p->sql[p->pos], 0)) {
            perr(p, "invalid numeric literal");
            return -1;
        }
        size_t n = p->pos - start;
        char tmp[128];
        if (n >= sizeof(tmp)) { perr(p, "numeric literal is too long"); return -1; }
        memcpy(tmp, p->sql + start, n);
        tmp[n] = '\0';
        t->kind = TK_NUMBER;
        t->start = p->sql + start;
        t->len = n;
        if (!real) {
            errno = 0;
            char *end = NULL;
            long long v = strtoll(tmp, &end, 10);
            if (errno == ERANGE) {
                real = 1;
            } else {
                t->ival = v;
                t->is_real = 0;
                return 0;
            }
        }
        errno = 0;
        t->rval = strtod(tmp, NULL);
        t->is_real = 1;
        return 0;
    }
    if (ident_char(c, 1) && !isdigit(c)) {
        size_t start = p->pos;
        while (p->pos < p->len &&
               ident_char((unsigned char)p->sql[p->pos], 0)) p->pos++;
        t->kind = TK_IDENT;
        t->start = p->sql + start;
        t->len = p->pos - start;
        return 0;
    }
    if (p->pos + 1 < p->len) {
        char a = p->sql[p->pos], b = p->sql[p->pos + 1];
        if ((a == '|' && b == '|')) {
            p->pos += 2;
            t->kind = TK_OP;
            t->start = p->sql + p->pos - 2;
            t->len = 2;
            t->op = 1004;
            return 0;
        }
        if ((a == '<' && (b == '=' || b == '>')) ||
            (a == '>' && b == '=') || (a == '!' && b == '=')) {
            p->pos += 2;
            t->kind = TK_OP;
            t->start = p->sql + p->pos - 2;
            t->len = 2;
            if (a == '<' && b == '=') t->op = 1001;
            else if (a == '>' && b == '=') t->op = 1002;
            else t->op = 1003;
            return 0;
        }
    }
    p->pos++;
    t->start = p->sql + p->pos - 1;
    t->len = 1;
    if (strchr("=<>+-*/%(),.;", (int)c) != NULL) {
        t->kind = TK_PUNCT;
        t->op = (int)c;
        return 0;
    }
    perr(p, "unexpected character in SQL");
    return -1;
}

static int advance(Parser *p) {
    if (lex_more(p, &p->tok) != 0) return -1;
    return 0;
}

static int is_clause_kw(const Token *t) {
    static const char *const kws[] = {
        "FROM", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET",
        "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "CROSS", "ON",
        "UNION", "EXCEPT", "INTERSECT", "AS", "ASC", "DESC", "AND", "OR",
        "NOT", "IS", "IN", "BETWEEN", "LIKE", "GLOB", "ESCAPE", "SELECT", "BY", "WHEN", "THEN",
        "ELSE", "END", "CASE"
    };
    if (t->kind != TK_IDENT) return 0;
    for (size_t i = 0; i < sizeof(kws) / sizeof(kws[0]); i++)
        if (ci_equal_n(t->start, t->len, kws[i])) return 1;
    return 0;
}

static HqExpr *new_expr(Parser *p, HqExprKind kind) {
    HqExpr *e = (HqExpr *)hq_arena_alloc(p->arena, sizeof(HqExpr));
    if (e == NULL) { perr(p, "out of memory"); return NULL; }
    memset(e, 0, sizeof(*e));
    e->kind = kind;
    e->table_index = -1;
    e->column_index = -1;
    e->flat_column = -1;
    e->agg_index = -1;
    return e;
}

static HqExpr *literal_expr(Parser *p, const HqVal *v) {
    HqExpr *e = new_expr(p, HQE_LITERAL);
    if (e == NULL) return NULL;
    e->literal = *v;
    return e;
}

static HqExpr *new_string_literal(Parser *p, const char *s, size_t len) {
    HqExpr *e = new_expr(p, HQE_LITERAL);
    if (e == NULL) return NULL;
    e->literal.type = HQ_TEXT;
    e->literal.owned = 0;
    e->literal.p = (const unsigned char *)s;
    e->literal.n = len;
    return e;
}

static int parse_expr(Parser *p, HqExpr **out);

/* Called with the current token just after the opening '('. */
static int parse_arg_list(Parser *p, HqExpr ***args_out, size_t *count_out) {
    size_t cap = 4, count = 0;
    HqExpr **args = (HqExpr **)hq_arena_alloc(p->arena, cap * sizeof(HqExpr *));
    if (args == NULL) { perr(p, "out of memory"); return -1; }
    if (tok_punct(&p->tok, ')')) {
        if (advance(p) != 0) return -1;
        *args_out = args;
        *count_out = 0;
        return 0;
    }
    for (;;) {
        HqExpr *arg = NULL;
        if (parse_expr(p, &arg) != 0) return -1;
        if (count == cap) {
            size_t next = cap * 2;
            HqExpr **grown = (HqExpr **)hq_arena_alloc(p->arena, next * sizeof(HqExpr *));
            if (grown == NULL) { perr(p, "out of memory"); return -1; }
            memcpy(grown, args, count * sizeof(HqExpr *));
            args = grown; cap = next;
        }
        args[count++] = arg;
        if (tok_punct(&p->tok, ',')) {
            if (advance(p) != 0) return -1;
            continue;
        }
        break;
    }
    if (!tok_punct(&p->tok, ')')) { perr(p, "expected ')' after arguments"); return -1; }
    if (advance(p) != 0) return -1;
    *args_out = args;
    *count_out = count;
    return 0;
}

static HqExpr *parse_primary(Parser *p) {
    Token *t = &p->tok;
    if (t->kind == TK_NUMBER) {
        HqVal v;
        memset(&v, 0, sizeof(v));
        if (t->is_real) { v.type = HQ_REAL; v.r = t->rval; }
        else { v.type = HQ_INT; v.i = t->ival; }
        HqExpr *e = literal_expr(p, &v);
        if (e == NULL) return NULL;
        if (advance(p) != 0) return NULL;
        return e;
    }
    if (t->kind == TK_BLOB) {
        HqExpr *e = new_expr(p, HQE_LITERAL);
        if (e == NULL) return NULL;
        e->literal.type = HQ_BLOB;
        e->literal.owned = 0;
        e->literal.p = (const unsigned char *)t->text;
        e->literal.n = t->len;
        if (advance(p) != 0) return NULL;
        return e;
    }
    if (t->kind == TK_STRING) {
        HqExpr *e = new_string_literal(p, t->text, t->len);
        if (e == NULL) return NULL;
        if (advance(p) != 0) return NULL;
        return e;
    }
    if (tok_punct(t, '(')) {
        if (advance(p) != 0) return NULL;
        HqExpr *e = NULL;
        if (parse_expr(p, &e) != 0) return NULL;
        if (!tok_punct(&p->tok, ')')) { perr(p, "expected ')'"); return NULL; }
        if (advance(p) != 0) return NULL;
        return e;
    }
    if (tok_punct(t, '*')) {
        HqExpr *e = new_expr(p, HQE_STAR);
        if (e == NULL) return NULL;
        if (advance(p) != 0) return NULL;
        return e;
    }
    if (t->kind != TK_IDENT) { perr(p, "expected an expression"); return NULL; }
    if (tok_kw(t, "NULL")) {
        HqVal v; memset(&v, 0, sizeof(v)); v.type = HQ_NULL;
        HqExpr *e = literal_expr(p, &v);
        if (e == NULL) return NULL;
        if (advance(p) != 0) return NULL;
        return e;
    }
    if (tok_kw(t, "TRUE") || tok_kw(t, "FALSE")) {
        HqVal v; memset(&v, 0, sizeof(v)); v.type = HQ_INT;
        v.i = tok_kw(t, "TRUE") ? 1 : 0;
        HqExpr *e = literal_expr(p, &v);
        if (e == NULL) return NULL;
        if (advance(p) != 0) return NULL;
        return e;
    }
    if (tok_kw(t, "CAST")) {
        if (advance(p) != 0) return NULL;
        if (!tok_punct(&p->tok, '(')) { perr(p, "expected '(' after CAST"); return NULL; }
        if (advance(p) != 0) return NULL;
        HqExpr *inner = NULL;
        if (parse_expr(p, &inner) != 0) return NULL;
        if (!tok_kw(&p->tok, "AS")) { perr(p, "expected AS in CAST"); return NULL; }
        if (advance(p) != 0) return NULL;
        if (p->tok.kind != TK_IDENT) { perr(p, "expected a CAST target type"); return NULL; }
        const char *target = NULL;
        if (ci_equal_n(p->tok.start, p->tok.len, "INTEGER") || ci_equal_n(p->tok.start, p->tok.len, "INT"))
            target = "__cast_integer";
        else if (ci_equal_n(p->tok.start, p->tok.len, "TEXT") || ci_equal_n(p->tok.start, p->tok.len, "VARCHAR"))
            target = "__cast_text";
        else if (ci_equal_n(p->tok.start, p->tok.len, "REAL") || ci_equal_n(p->tok.start, p->tok.len, "DOUBLE") ||
                 ci_equal_n(p->tok.start, p->tok.len, "FLOAT"))
            target = "__cast_real";
        else if (ci_equal_n(p->tok.start, p->tok.len, "NUMERIC"))
            target = "__cast_numeric";
        else if (ci_equal_n(p->tok.start, p->tok.len, "BLOB") ||
                 ci_equal_n(p->tok.start, p->tok.len, "BINARY"))
            target = "__cast_blob";
        else { perr(p, "unsupported CAST target type (use INTEGER, TEXT, REAL, NUMERIC or BLOB)"); return NULL; }
        if (advance(p) != 0) return NULL;
        if (!tok_punct(&p->tok, ')')) { perr(p, "expected ')' after CAST type"); return NULL; }
        if (advance(p) != 0) return NULL;
        HqExpr *e = new_expr(p, HQE_FUNC);
        if (e == NULL) { perr(p, "out of memory"); return NULL; }
        HqExpr **args = (HqExpr **)hq_arena_alloc(p->arena, sizeof(HqExpr *));
        if (args == NULL) { perr(p, "out of memory"); return NULL; }
        args[0] = inner;
        e->name = hq_arena_strndup(p->arena, target, strlen(target));
        e->args = args; e->arg_count = 1;
        return e;
    }
    if (tok_kw(t, "CASE")) {
        if (advance(p) != 0) return NULL;
        HqExpr *operand = NULL;
        if (!tok_kw(&p->tok, "WHEN")) {
            if (parse_expr(p, &operand) != 0) return NULL;
            if (!tok_kw(&p->tok, "WHEN")) {
                perr(p, "expected WHEN in CASE");
                return NULL;
            }
        }
        size_t cap = 8, count = 0;
        HqExpr **tmp = (HqExpr **)malloc(cap * sizeof(HqExpr *));
        if (tmp == NULL) { perr(p, "out of memory"); return NULL; }
        while (tok_kw(&p->tok, "WHEN")) {
            if (advance(p) != 0) { free(tmp); return NULL; }
            HqExpr *when_expr = NULL, *val = NULL;
            if (parse_expr(p, &when_expr) != 0) { free(tmp); return NULL; }
            if (!tok_kw(&p->tok, "THEN")) { perr(p, "expected THEN in CASE"); free(tmp); return NULL; }
            if (advance(p) != 0) { free(tmp); return NULL; }
            if (parse_expr(p, &val) != 0) { free(tmp); return NULL; }
            if (count + 2 > cap) {
                size_t next = cap * 2;
                HqExpr **grown = (HqExpr **)realloc(tmp, next * sizeof(HqExpr *));
                if (grown == NULL) { free(tmp); perr(p, "out of memory"); return NULL; }
                tmp = grown; cap = next;
            }
            HqExpr *cond = when_expr;
            if (operand != NULL) {
                cond = new_expr(p, HQE_BINARY);
                if (cond == NULL) { free(tmp); perr(p, "out of memory"); return NULL; }
                cond->op = HQOP_EQ;
                cond->a = operand;
                cond->b = when_expr;
            }
            tmp[count++] = cond; tmp[count++] = val;
        }
        if (tok_kw(&p->tok, "ELSE")) {
            if (advance(p) != 0) { free(tmp); return NULL; }
            HqExpr *val = NULL;
            if (parse_expr(p, &val) != 0) { free(tmp); return NULL; }
            if (count + 1 > cap) {
                HqExpr **grown = (HqExpr **)realloc(tmp, (count + 1) * sizeof(HqExpr *));
                if (grown == NULL) { free(tmp); perr(p, "out of memory"); return NULL; }
                tmp = grown; cap = count + 1;
            }
            tmp[count++] = val;
        }
        if (!tok_kw(&p->tok, "END")) { perr(p, "expected END in CASE"); free(tmp); return NULL; }
        if (advance(p) != 0) { free(tmp); return NULL; }
        HqExpr **args = (HqExpr **)hq_arena_alloc(p->arena, count * sizeof(HqExpr *));
        if (args == NULL) { free(tmp); perr(p, "out of memory"); return NULL; }
        memcpy(args, tmp, count * sizeof(HqExpr *));
        free(tmp);
        HqExpr *e = new_expr(p, HQE_FUNC);
        if (e == NULL) { perr(p, "out of memory"); return NULL; }
        e->name = hq_arena_strndup(p->arena, "__case", 6);
        e->args = args; e->arg_count = count;
        return e;
    }
    if (tok_kw(t, "EXISTS") || tok_kw(t, "SELECT")) {
        perr(p, "subqueries are not supported");
        return NULL;
    }
    char *name = t->text != NULL ? t->text
                                 : hq_arena_strndup(p->arena, t->start, t->len);
    if (name == NULL) { perr(p, "out of memory"); return NULL; }
    if (advance(p) != 0) return NULL;
    /* MATCH PHRASE(...) / MATCH NEAR(...) keyword forms */
    if (ci_equal_n(name, strlen(name), "MATCH") && p->tok.kind == TK_IDENT &&
        (tok_kw(&p->tok, "PHRASE") || tok_kw(&p->tok, "NEAR"))) {
        int mode = tok_kw(&p->tok, "PHRASE") ? 1 : 2;
        if (advance(p) != 0) return NULL;
        HqExpr **args = NULL; size_t nargs = 0;
        if (!tok_punct(&p->tok, '(')) { perr(p, "expected '('"); return NULL; }
        if (advance(p) != 0) return NULL;
        if (parse_arg_list(p, &args, &nargs) != 0) return NULL;
        HqExpr *e = new_expr(p, HQE_MATCH);
        if (e == NULL) return NULL;
        e->match_mode = mode;
        if (nargs == 2) { e->a = args[0]; e->b = args[1]; }
        else if (nargs == 3 && mode == 2) { e->a = args[0]; e->b = args[1]; e->c = args[2]; }
        else { perr(p, "MATCH PHRASE expects (column, query); NEAR expects (column, query, k)"); return NULL; }
        return e;
    }
    if (tok_punct(&p->tok, '(')) {
        int is_agg = ci_equal_n(name, strlen(name), "COUNT") ||
                     ci_equal_n(name, strlen(name), "SUM") ||
                     ci_equal_n(name, strlen(name), "TOTAL") ||
                     ci_equal_n(name, strlen(name), "AVG") ||
                     ci_equal_n(name, strlen(name), "MIN") ||
                     ci_equal_n(name, strlen(name), "MAX") ||
                     ci_equal_n(name, strlen(name), "GROUP_CONCAT") ||
                     ci_equal_n(name, strlen(name), "JSON_GROUP_ARRAY") ||
                     ci_equal_n(name, strlen(name), "JSON_GROUP_OBJECT");
        int is_match = ci_equal_n(name, strlen(name), "MATCH") ||
                       ci_equal_n(name, strlen(name), "MATCH_ANY") ||
                       ci_equal_n(name, strlen(name), "PHRASE") ||
                       ci_equal_n(name, strlen(name), "NEAR") ||
                       ci_equal_n(name, strlen(name), "MATCH_FUZZY");
        if (advance(p) != 0) return NULL;
        int distinct = 0, is_star = 0;
        if (tok_kw(&p->tok, "DISTINCT")) {
            distinct = 1;
            if (advance(p) != 0) return NULL;
        }
        HqExpr **args = NULL; size_t nargs = 0;
        if (tok_punct(&p->tok, '*')) {
            is_star = 1;
            if (advance(p) != 0) return NULL;
            if (tok_punct(&p->tok, ')')) {
                if (advance(p) != 0) return NULL;
            } else if (tok_punct(&p->tok, ',')) {
                /* COUNT(a, b) is not supported */
                perr(p, "'*' cannot be combined with other arguments");
                return NULL;
            } else {
                perr(p, "expected ')'");
                return NULL;
            }
        } else {
            if (tok_punct(&p->tok, ')')) {
                args = (HqExpr **)hq_arena_alloc(p->arena, sizeof(HqExpr *));
                if (args == NULL) { perr(p, "out of memory"); return NULL; }
                if (advance(p) != 0) return NULL;
            } else if (parse_arg_list(p, &args, &nargs) != 0) {
                return NULL;
            }
            if (is_match) {
                int mode = ci_equal_n(name, strlen(name), "MATCH") ? 0 :
                           ci_equal_n(name, strlen(name), "MATCH_ANY") ? 3 :
                           ci_equal_n(name, strlen(name), "PHRASE") ? 1 :
                           ci_equal_n(name, strlen(name), "MATCH_FUZZY") ? 4 : 2;
                HqExpr *e = new_expr(p, HQE_MATCH);
                if (e == NULL) return NULL;
                e->match_mode = mode;
                if (nargs == 2) { e->a = args[0]; e->b = args[1]; }
                else if (nargs == 3 && (mode == 2 || mode == 4)) { e->a = args[0]; e->b = args[1]; e->c = args[2]; }
                else { perr(p, "MATCH/PHRASE expect (column, query); NEAR expects (column, query, k)"); return NULL; }
                return e;
            }
            if (is_agg && nargs > 1 &&
                (ci_equal_n(name, strlen(name), "MIN") ||
                 ci_equal_n(name, strlen(name), "MAX"))) {
                is_agg = 0;
            }
            HqExpr *e = new_expr(p, is_agg ? HQE_AGG : HQE_FUNC);
            if (e == NULL) return NULL;
            e->name = name;
            e->distinct = distinct;
            e->is_star = is_star;
            e->args = args;
            e->arg_count = nargs;
            if (is_agg && is_star) {
                if (!ci_equal_n(name, strlen(name), "COUNT")) {
                    perr(p, "'*' is only valid in COUNT(*)");
                    return NULL;
                }
                return e;
            }
            return e;
        }
        if (!is_agg) { perr(p, "'*' is only valid in COUNT(*)"); return NULL; }
        HqExpr *e = new_expr(p, HQE_AGG);
        if (e == NULL) return NULL;
        e->name = name;
        e->is_star = 1;
        e->distinct = distinct;
        return e;
    }
    /* column reference, possibly table.column */
    if (tok_punct(&p->tok, '.')) {
        if (advance(p) != 0) return NULL;
        if (tok_punct(&p->tok, '*')) {
            HqExpr *e = new_expr(p, HQE_STAR);
            if (e == NULL) return NULL;
            e->name = name;
            if (advance(p) != 0) return NULL;
            return e;
        }
        if (p->tok.kind != TK_IDENT) { perr(p, "expected column name after '.'"); return NULL; }
        char *col = p->tok.text != NULL ? p->tok.text
                                        : hq_arena_strndup(p->arena, p->tok.start, p->tok.len);
        if (col == NULL) { perr(p, "out of memory"); return NULL; }
        if (advance(p) != 0) return NULL;
        HqExpr *e = new_expr(p, HQE_COLUMN);
        if (e == NULL) return NULL;
        e->table = name;
        e->name = col;
        return e;
    }
    HqExpr *e = new_expr(p, HQE_COLUMN);
    if (e == NULL) return NULL;
    e->name = name;
    return e;
}

static HqExpr *parse_unary(Parser *p) {
    if (tok_punct(&p->tok, '+') || tok_punct(&p->tok, '-')) {
        int op = p->tok.op == '-' ? HQOP_NEG : HQOP_POS;
        if (advance(p) != 0) return NULL;
        HqExpr *inner = parse_unary(p);
        if (inner == NULL) return NULL;
        HqExpr *e = new_expr(p, HQE_UNARY);
        if (e == NULL) return NULL;
        e->op = op;
        e->a = inner;
        return e;
    }
    return parse_primary(p);
}

static HqExpr *parse_concat(Parser *p) {
    HqExpr *left = parse_unary(p);
    if (left == NULL) return NULL;
    while (p->tok.kind == TK_OP && p->tok.op == 1004) {
        if (advance(p) != 0) return NULL;
        HqExpr *right = parse_unary(p);
        if (right == NULL) return NULL;
        HqExpr *e = new_expr(p, HQE_BINARY);
        if (e == NULL) return NULL;
        e->op = HQOP_CONCAT; e->a = left; e->b = right;
        left = e;
    }
    return left;
}

static HqExpr *parse_mul(Parser *p) {
    HqExpr *left = parse_concat(p);
    if (left == NULL) return NULL;
    for (;;) {
        int op = 0;
        if (tok_punct(&p->tok, '*')) op = HQOP_MUL;
        else if (tok_punct(&p->tok, '/')) op = HQOP_DIV;
        else if (tok_punct(&p->tok, '%')) op = HQOP_MOD;
        else break;
        if (advance(p) != 0) return NULL;
        HqExpr *right = parse_concat(p);
        if (right == NULL) return NULL;
        HqExpr *e = new_expr(p, HQE_BINARY);
        if (e == NULL) return NULL;
        e->op = op; e->a = left; e->b = right;
        left = e;
    }
    return left;
}

static HqExpr *parse_add(Parser *p) {
    HqExpr *left = parse_mul(p);
    if (left == NULL) return NULL;
    for (;;) {
        int op = 0;
        if (tok_punct(&p->tok, '+')) op = HQOP_ADD;
        else if (tok_punct(&p->tok, '-')) op = HQOP_SUB;
        else break;
        if (advance(p) != 0) return NULL;
        HqExpr *right = parse_mul(p);
        if (right == NULL) return NULL;
        HqExpr *e = new_expr(p, HQE_BINARY);
        if (e == NULL) return NULL;
        e->op = op; e->a = left; e->b = right;
        left = e;
    }
    return left;
}

static HqExpr *parse_comparison(Parser *p) {
    HqExpr *left = parse_add(p);
    if (left == NULL) return NULL;
    for (;;) {
        int negated = 0;
        if (tok_kw(&p->tok, "NOT")) {
            Parser save = *p;
            if (advance(p) != 0) return NULL;
            if (tok_kw(&p->tok, "BETWEEN") || tok_kw(&p->tok, "IN") ||
                tok_kw(&p->tok, "LIKE") || tok_kw(&p->tok, "GLOB")) {
                negated = 1;
            } else {
                *p = save;
                break;
            }
        }
        if (tok_kw(&p->tok, "IS")) {
            if (advance(p) != 0) return NULL;
            int is_not = 0;
            if (tok_kw(&p->tok, "NOT")) { is_not = 1; if (advance(p) != 0) return NULL; }
            if (tok_kw(&p->tok, "DISTINCT")) {
                if (advance(p) != 0) return NULL;
                if (!tok_kw(&p->tok, "FROM")) { perr(p, "expected FROM after IS DISTINCT"); return NULL; }
                if (advance(p) != 0) return NULL;
                HqExpr *right = parse_add(p);
                if (right == NULL) return NULL;
                HqExpr *e = new_expr(p, HQE_ISDISTINCT);
                if (e == NULL) return NULL;
                e->negated = is_not; e->a = left; e->b = right;
                left = e;
                continue;
            }
            if (tok_kw(&p->tok, "NULL")) {
                if (advance(p) != 0) return NULL;
                HqExpr *e = new_expr(p, HQE_ISNULL);
                if (e == NULL) return NULL;
                e->negated = is_not; e->a = left;
                left = e;
                continue;
            }
            if (tok_kw(&p->tok, "TRUE") || tok_kw(&p->tok, "FALSE") ||
                tok_kw(&p->tok, "UNKNOWN")) {
                int expected = tok_kw(&p->tok, "TRUE") ? 1
                             : tok_kw(&p->tok, "FALSE") ? 0 : 2;
                if (advance(p) != 0) return NULL;
                HqExpr *e = new_expr(p, HQE_ISBOOL);
                if (e == NULL) return NULL;
                e->negated = is_not; e->op = expected; e->a = left;
                left = e;
                continue;
            }
            perr(p, "IS supports only NULL, TRUE, FALSE or UNKNOWN");
            return NULL;
        }
        if (tok_kw(&p->tok, "BETWEEN")) {
            if (advance(p) != 0) return NULL;
            HqExpr *lo = parse_add(p);
            if (lo == NULL) return NULL;
            if (!tok_kw(&p->tok, "AND")) { perr(p, "expected AND in BETWEEN"); return NULL; }
            if (advance(p) != 0) return NULL;
            HqExpr *hi = parse_add(p);
            if (hi == NULL) return NULL;
            HqExpr *e = new_expr(p, HQE_BETWEEN);
            if (e == NULL) return NULL;
            e->negated = negated; e->a = left; e->b = lo; e->c = hi;
            left = e;
            continue;
        }
        if (tok_kw(&p->tok, "IN")) {
            if (advance(p) != 0) return NULL;
            if (!tok_punct(&p->tok, '(')) { perr(p, "expected '(' after IN"); return NULL; }
            if (advance(p) != 0) return NULL;
            size_t cap = 4, count = 0;
            HqExpr **args = (HqExpr **)hq_arena_alloc(p->arena, cap * sizeof(HqExpr *));
            if (args == NULL) { perr(p, "out of memory"); return NULL; }
            for (;;) {
                HqExpr *arg = NULL;
                if (parse_expr(p, &arg) != 0) return NULL;
                if (count == cap) {
                    size_t next = cap * 2;
                    HqExpr **grown = (HqExpr **)hq_arena_alloc(p->arena, next * sizeof(HqExpr *));
                    if (grown == NULL) { perr(p, "out of memory"); return NULL; }
                    memcpy(grown, args, count * sizeof(HqExpr *));
                    args = grown; cap = next;
                }
                args[count++] = arg;
                if (tok_punct(&p->tok, ',')) { if (advance(p) != 0) return NULL; continue; }
                break;
            }
            if (!tok_punct(&p->tok, ')')) { perr(p, "expected ')' after IN list"); return NULL; }
            if (advance(p) != 0) return NULL;
            HqExpr *e = new_expr(p, HQE_IN);
            if (e == NULL) return NULL;
            e->negated = negated; e->a = left; e->args = args; e->arg_count = count;
            left = e;
            continue;
        }
        if (tok_kw(&p->tok, "LIKE")) {
            if (advance(p) != 0) return NULL;
            HqExpr *pat = parse_add(p);
            if (pat == NULL) return NULL;
            HqExpr *e = new_expr(p, HQE_LIKE);
            if (e == NULL) return NULL;
            e->negated = negated; e->a = left; e->b = pat;
            if (tok_kw(&p->tok, "ESCAPE")) {
                if (advance(p) != 0) return NULL;
                HqExpr *esc = parse_add(p);
                if (esc == NULL) return NULL;
                e->c = esc;
            }
            left = e;
            continue;
        }
        if (tok_kw(&p->tok, "GLOB")) {
            if (advance(p) != 0) return NULL;
            HqExpr *pat = parse_add(p);
            if (pat == NULL) return NULL;
            HqExpr *e = new_expr(p, HQE_LIKE);
            if (e == NULL) return NULL;
            e->negated = negated; e->a = left; e->b = pat; e->op = 1;
            left = e;
            continue;
        }
        if (negated) { perr(p, "expected BETWEEN, IN, LIKE or GLOB after NOT"); return NULL; }
        int op = 0;
        if (tok_punct(&p->tok, '=')) op = HQOP_EQ;
        else if (tok_punct(&p->tok, '<')) op = HQOP_LT;
        else if (tok_punct(&p->tok, '>')) op = HQOP_GT;
        else if (p->tok.kind == TK_OP) {
            if (p->tok.op == 1001) op = HQOP_LE;
            else if (p->tok.op == 1002) op = HQOP_GE;
            else if (p->tok.op == 1003) op = HQOP_NE;
        }
        if (!op) break;
        if (advance(p) != 0) return NULL;
        HqExpr *right = parse_add(p);
        if (right == NULL) return NULL;
        HqExpr *e = new_expr(p, HQE_BINARY);
        if (e == NULL) return NULL;
        e->op = op; e->a = left; e->b = right;
        left = e;
    }
    return left;
}

static HqExpr *parse_not(Parser *p) {
    if (tok_kw(&p->tok, "NOT")) {
        if (advance(p) != 0) return NULL;
        HqExpr *inner = parse_not(p);
        if (inner == NULL) return NULL;
        HqExpr *e = new_expr(p, HQE_UNARY);
        if (e == NULL) return NULL;
        e->op = HQOP_NOT; e->a = inner;
        return e;
    }
    return parse_comparison(p);
}

static HqExpr *parse_and(Parser *p) {
    HqExpr *left = parse_not(p);
    if (left == NULL) return NULL;
    while (tok_kw(&p->tok, "AND")) {
        if (advance(p) != 0) return NULL;
        HqExpr *right = parse_not(p);
        if (right == NULL) return NULL;
        HqExpr *e = new_expr(p, HQE_BINARY);
        if (e == NULL) return NULL;
        e->op = HQOP_AND; e->a = left; e->b = right;
        left = e;
    }
    return left;
}

static HqExpr *parse_or(Parser *p) {
    HqExpr *left = parse_and(p);
    if (left == NULL) return NULL;
    while (tok_kw(&p->tok, "OR")) {
        if (advance(p) != 0) return NULL;
        HqExpr *right = parse_and(p);
        if (right == NULL) return NULL;
        HqExpr *e = new_expr(p, HQE_BINARY);
        if (e == NULL) return NULL;
        e->op = HQOP_OR; e->a = left; e->b = right;
        left = e;
    }
    return left;
}

static int parse_expr(Parser *p, HqExpr **out) {
    HqExpr *e = parse_or(p);
    if (e == NULL) return -1;
    *out = e;
    return 0;
}

static int parse_optional_alias(Parser *p, char **alias) {
    *alias = NULL;
    if (tok_kw(&p->tok, "AS")) {
        if (advance(p) != 0) return -1;
        if (p->tok.kind != TK_IDENT && p->tok.kind != TK_STRING) {
            perr(p, "expected alias after AS");
            return -1;
        }
        *alias = p->tok.text != NULL ? p->tok.text
                                     : hq_arena_strndup(p->arena, p->tok.start, p->tok.len);
        if (*alias == NULL) { perr(p, "out of memory"); return -1; }
        return advance(p);
    }
    if (p->tok.kind == TK_IDENT && !is_clause_kw(&p->tok)) {
        *alias = p->tok.text != NULL ? p->tok.text
                                     : hq_arena_strndup(p->arena, p->tok.start, p->tok.len);
        if (*alias == NULL) { perr(p, "out of memory"); return -1; }
        return advance(p);
    }
    return 0;
}

static int parse_table_name(Parser *p, char **out) {
    if (p->tok.kind != TK_IDENT) { perr(p, "expected table name"); return -1; }
    char *tname = p->tok.text != NULL ? p->tok.text
                                      : hq_arena_strndup(p->arena, p->tok.start, p->tok.len);
    if (tname == NULL) { perr(p, "out of memory"); return -1; }
    if (advance(p) != 0) return -1;
    if (tok_punct(&p->tok, '.')) {
        if (advance(p) != 0) return -1;
        if (p->tok.kind != TK_IDENT) { perr(p, "expected table name after '.'"); return -1; }
        char *second = p->tok.text != NULL ? p->tok.text
                                          : hq_arena_strndup(p->arena, p->tok.start, p->tok.len);
        if (second == NULL) { perr(p, "out of memory"); return -1; }
        size_t nl = strlen(tname) + 1 + strlen(second) + 1;
        char *full = (char *)hq_arena_alloc(p->arena, nl);
        if (full == NULL) { perr(p, "out of memory"); return -1; }
        snprintf(full, nl, "%s.%s", tname, second);
        tname = full;
        if (advance(p) != 0) return -1;
    }
    *out = tname;
    return 0;
}

int hq_parse_select(HqArena *arena, const char *sql, HqStmt **out,
                    char *error, size_t error_len) {
    Parser p;
    memset(&p, 0, sizeof(p));
    p.sql = sql; p.len = strlen(sql); p.arena = arena;
    p.error = error; p.error_len = error_len;
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (advance(&p) != 0) return -1;
    HqStmt *stmt = (HqStmt *)hq_arena_alloc(arena, sizeof(HqStmt));
    if (stmt == NULL) { perr(&p, "out of memory"); return -1; }
    memset(stmt, 0, sizeof(*stmt));
    stmt->limit = -1; stmt->offset = 0;
    if (tok_kw(&p.tok, "EXPLAIN")) {
        stmt->explain = 1;
        if (advance(&p) != 0) return -1;
    }
    if (!tok_kw(&p.tok, "SELECT")) {
        perr(&p, "only read-only SELECT statements are supported");
        return -1;
    }
    if (advance(&p) != 0) return -1;
    if (tok_kw(&p.tok, "DISTINCT")) {
        stmt->distinct = 1;
        if (advance(&p) != 0) return -1;
    }
    size_t item_cap = 8, item_count = 0;
    HqSelectItem *items = (HqSelectItem *)hq_arena_alloc(arena, item_cap * sizeof(HqSelectItem));
    if (items == NULL) { perr(&p, "out of memory"); return -1; }
    for (;;) {
        if (item_count == item_cap) {
            size_t next = item_cap * 2;
            HqSelectItem *grown = (HqSelectItem *)hq_arena_alloc(arena, next * sizeof(HqSelectItem));
            if (grown == NULL) { perr(&p, "out of memory"); return -1; }
            memcpy(grown, items, item_count * sizeof(HqSelectItem));
            items = grown; item_cap = next;
        }
        HqSelectItem *item = &items[item_count];
        memset(item, 0, sizeof(*item));
        if (tok_punct(&p.tok, '*')) {
            item->is_star = 1;
            if (advance(&p) != 0) return -1;
            item_count++;
        } else {
            HqExpr *e = NULL;
            if (parse_expr(&p, &e) != 0) return -1;
            if (e->kind == HQE_STAR) {
                item->is_star = 1;
                item->star_table = e->name;
                item->expr = NULL;
            } else {
                item->expr = e;
                if (parse_optional_alias(&p, &item->alias) != 0) return -1;
            }
            item_count++;
        }
        if (tok_punct(&p.tok, ',')) {
            if (advance(&p) != 0) return -1;
            continue;
        }
        break;
    }
    stmt->items = items;
    stmt->item_count = item_count;
    if (!tok_kw(&p.tok, "FROM")) { perr(&p, "expected FROM"); return -1; }
    if (advance(&p) != 0) return -1;
    size_t table_cap = 2, table_count = 0;
    HqTableRef *tables = (HqTableRef *)hq_arena_alloc(arena, table_cap * sizeof(HqTableRef));
    if (tables == NULL) { perr(&p, "out of memory"); return -1; }
    for (;;) {
        char *tname = NULL;
        if (parse_table_name(&p, &tname) != 0) return -1;
        char *alias = NULL;
        if (parse_optional_alias(&p, &alias) != 0) return -1;
        if (table_count == table_cap) {
            size_t next = table_cap * 2;
            HqTableRef *grown = (HqTableRef *)hq_arena_alloc(arena, next * sizeof(HqTableRef));
            if (grown == NULL) { perr(&p, "out of memory"); return -1; }
            memcpy(grown, tables, table_count * sizeof(HqTableRef));
            tables = grown; table_cap = next;
        }
        tables[table_count].name = tname;
        tables[table_count].alias = alias != NULL ? alias : tname;
        table_count++;
        break;
    }
    size_t join_cap = 2, join_count = 0;
    HqJoin *joins = (HqJoin *)hq_arena_alloc(arena, join_cap * sizeof(HqJoin));
    if (joins == NULL) { perr(&p, "out of memory"); return -1; }
    while (1) {
        if (tok_kw(&p.tok, "INNER")) {
            if (advance(&p) != 0) return -1;
            if (!tok_kw(&p.tok, "JOIN")) { perr(&p, "expected JOIN after INNER"); return -1; }
        } else if (tok_kw(&p.tok, "LEFT") || tok_kw(&p.tok, "RIGHT") ||
                   tok_kw(&p.tok, "FULL") || tok_kw(&p.tok, "CROSS")) {
            perr(&p, "only INNER JOIN is supported");
            return -1;
        } else if (!tok_kw(&p.tok, "JOIN")) {
            break;
        }
        if (advance(&p) != 0) return -1;
        char *tname = NULL;
        if (parse_table_name(&p, &tname) != 0) return -1;
        char *alias = NULL;
        if (parse_optional_alias(&p, &alias) != 0) return -1;
        if (!tok_kw(&p.tok, "ON")) { perr(&p, "expected ON after JOIN table"); return -1; }
        if (advance(&p) != 0) return -1;
        HqExpr *on = NULL;
        if (parse_expr(&p, &on) != 0) return -1;
        if (table_count == table_cap) {
            size_t next = table_cap * 2;
            HqTableRef *grown = (HqTableRef *)hq_arena_alloc(arena, next * sizeof(HqTableRef));
            if (grown == NULL) { perr(&p, "out of memory"); return -1; }
            memcpy(grown, tables, table_count * sizeof(HqTableRef));
            tables = grown; table_cap = next;
        }
        if (join_count == join_cap) {
            size_t next = join_cap * 2;
            HqJoin *grown = (HqJoin *)hq_arena_alloc(arena, next * sizeof(HqJoin));
            if (grown == NULL) { perr(&p, "out of memory"); return -1; }
            memcpy(grown, joins, join_count * sizeof(HqJoin));
            joins = grown; join_cap = next;
        }
        tables[table_count].name = tname;
        tables[table_count].alias = alias != NULL ? alias : tname;
        table_count++;
        joins[join_count].on = on;
        join_count++;
    }
    stmt->tables = tables; stmt->table_count = table_count;
    stmt->joins = joins; stmt->join_count = join_count;
    if (tok_kw(&p.tok, "WHERE")) {
        if (advance(&p) != 0) return -1;
        if (parse_expr(&p, &stmt->where) != 0) return -1;
    }
    if (tok_kw(&p.tok, "GROUP")) {
        if (advance(&p) != 0) return -1;
        if (!tok_kw(&p.tok, "BY")) { perr(&p, "expected BY after GROUP"); return -1; }
        if (advance(&p) != 0) return -1;
        size_t cap = 4, count = 0;
        HqExpr **list = (HqExpr **)hq_arena_alloc(arena, cap * sizeof(HqExpr *));
        if (list == NULL) { perr(&p, "out of memory"); return -1; }
        for (;;) {
            HqExpr *e = NULL;
            if (parse_expr(&p, &e) != 0) return -1;
            if (count == cap) {
                size_t next = cap * 2;
                HqExpr **grown = (HqExpr **)hq_arena_alloc(arena, next * sizeof(HqExpr *));
                if (grown == NULL) { perr(&p, "out of memory"); return -1; }
                memcpy(grown, list, count * sizeof(HqExpr *));
                list = grown; cap = next;
            }
            list[count++] = e;
            if (tok_punct(&p.tok, ',')) { if (advance(&p) != 0) return -1; continue; }
            break;
        }
        stmt->group = list; stmt->group_count = count;
    }
    if (tok_kw(&p.tok, "HAVING")) {
        if (advance(&p) != 0) return -1;
        if (parse_expr(&p, &stmt->having) != 0) return -1;
    }
    if (tok_kw(&p.tok, "ORDER")) {
        if (advance(&p) != 0) return -1;
        if (!tok_kw(&p.tok, "BY")) { perr(&p, "expected BY after ORDER"); return -1; }
        if (advance(&p) != 0) return -1;
        size_t cap = 4, count = 0;
        HqOrderItem *list = (HqOrderItem *)hq_arena_alloc(arena, cap * sizeof(HqOrderItem));
        if (list == NULL) { perr(&p, "out of memory"); return -1; }
        for (;;) {
            HqExpr *e = NULL;
            if (parse_expr(&p, &e) != 0) return -1;
            int desc = 0;
            if (tok_kw(&p.tok, "DESC")) { desc = 1; if (advance(&p) != 0) return -1; }
            else if (tok_kw(&p.tok, "ASC")) { if (advance(&p) != 0) return -1; }
            int nulls_set = 0, nulls_first = 0;
            if (tok_kw(&p.tok, "NULLS")) {
                if (advance(&p) != 0) return -1;
                if (tok_kw(&p.tok, "FIRST")) nulls_first = 1;
                else if (tok_kw(&p.tok, "LAST")) nulls_first = 0;
                else { perr(&p, "expected FIRST or LAST after NULLS"); return -1; }
                nulls_set = 1;
                if (advance(&p) != 0) return -1;
            }
            if (count == cap) {
                size_t next = cap * 2;
                HqOrderItem *grown = (HqOrderItem *)hq_arena_alloc(arena, next * sizeof(HqOrderItem));
                if (grown == NULL) { perr(&p, "out of memory"); return -1; }
                memcpy(grown, list, count * sizeof(HqOrderItem));
                list = grown; cap = next;
            }
            list[count].expr = e;
            list[count].desc = desc;
            list[count].out_col = -1;
            list[count].nulls_set = nulls_set;
            list[count].nulls_first = nulls_first;
            count++;
            if (tok_punct(&p.tok, ',')) { if (advance(&p) != 0) return -1; continue; }
            break;
        }
        stmt->order = list; stmt->order_count = count;
    }
    if (tok_kw(&p.tok, "LIMIT")) {
        if (advance(&p) != 0) return -1;
        if (p.tok.kind != TK_NUMBER || p.tok.is_real || p.tok.ival < 0) {
            perr(&p, "LIMIT must be a non-negative integer");
            return -1;
        }
        stmt->limit = p.tok.ival; stmt->has_limit = 1;
        if (advance(&p) != 0) return -1;
        if (tok_punct(&p.tok, ',')) {
            if (advance(&p) != 0) return -1;
            if (p.tok.kind != TK_NUMBER || p.tok.is_real || p.tok.ival < 0) {
                perr(&p, "LIMIT count must be a non-negative integer");
                return -1;
            }
            if (!stmt->has_offset) { stmt->offset = stmt->limit; stmt->has_offset = 1; }
            stmt->limit = p.tok.ival;
            if (advance(&p) != 0) return -1;
        }
    }
    if (tok_kw(&p.tok, "OFFSET")) {
        if (advance(&p) != 0) return -1;
        if (p.tok.kind != TK_NUMBER || p.tok.is_real || p.tok.ival < 0) {
            perr(&p, "OFFSET must be a non-negative integer");
            return -1;
        }
        stmt->offset = p.tok.ival; stmt->has_offset = 1;
        if (advance(&p) != 0) return -1;
    }
    if (tok_punct(&p.tok, ';')) {
        if (advance(&p) != 0) return -1;
    }
    if (p.tok.kind != TK_EOF) {
        perr(&p, "unexpected trailing input (only one statement is allowed)");
        return -1;
    }
    *out = stmt;
    return 0;
}
