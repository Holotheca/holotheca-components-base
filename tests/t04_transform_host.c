/* SPDX-License-Identifier: Apache-2.0 */
/* T04 test-only transform host: prints transformed text and per-hit original
 * word, equivalent word, rule id, original byte range and rules digest. */
#include "../src/query_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *read_file(const char *path, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, f); fclose(f); buf[got] = 0; *len_out = got; return buf;
}

static void print_json_string(const char *s, size_t n) {
    putchar('"');
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"') fputs("\\\"", stdout);
        else if (c == '\\') fputs("\\\\", stdout);
        else if (c == '\n') fputs("\\n", stdout);
        else if (c == '\r') fputs("\\r", stdout);
        else if (c == '\t') fputs("\\t", stdout);
        else if (c < 0x20) printf("\\u%04x", c);
        else putchar(c);
    }
    putchar('"');
}

int main(int argc, char **argv) {
    const char *dict = NULL, *text_file = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dict") == 0 && i + 1 < argc) dict = argv[++i];
        else if (strcmp(argv[i], "--text-file") == 0 && i + 1 < argc) text_file = argv[++i];
        else { fprintf(stderr, "t04-host: unknown argument %s\n", argv[i]); return 2; }
    }
    if (!dict || !text_file) { fprintf(stderr, "t04-host: --dict and --text-file are required\n"); return 2; }
    char err[512] = {0};
    HqTradSimp *ts = hq_tradsimpl_load(dict, err, sizeof(err));
    if (!ts) { fprintf(stderr, "t04-host: %s\n", err); return 1; }
    size_t tlen = 0;
    char *text = read_file(text_file, &tlen);
    if (!text) { fprintf(stderr, "t04-host: cannot read text file\n"); hq_tradsimpl_free(ts); return 1; }
    unsigned char *out = NULL; size_t olen = 0;
    HqTradSimpMap *map = NULL; size_t mcount = 0;
    HqTradSimpHit *hits = NULL; size_t hcount = 0;
    if (hq_tradsimpl_transform(ts, (const unsigned char *)text, tlen, &out, &olen,
                               &map, &mcount, &hits, &hcount, err, sizeof(err)) != 0) {
        fprintf(stderr, "t04-host: %s\n", err); free(text); hq_tradsimpl_free(ts); return 1;
    }
    printf("{\"rules_digest\":\"%s\",\"config\":%s,\"transformed\":", hq_tradsimpl_digest(ts), hq_tradsimpl_config_json(ts));
    print_json_string((const char *)out, olen);
    printf(",\"hits\":[");
    for (size_t i = 0; i < hcount; i++) {
        if (i) putchar(',');
        printf("{\"source\":"); print_json_string(hits[i].source, strlen(hits[i].source));
        printf(",\"target\":"); print_json_string(hits[i].target, strlen(hits[i].target));
        printf(",\"rule_id\":\"%s\",\"original_start\":%lu,\"original_end\":%lu,\"changed\":%s}",
               hits[i].rule_id, (unsigned long)hits[i].orig_start, (unsigned long)hits[i].orig_end,
               hits[i].changed ? "true" : "false");
    }
    printf("]}\n");
    free(out); free(map); free(hits); free(text); hq_tradsimpl_free(ts);
    return 0;
}
