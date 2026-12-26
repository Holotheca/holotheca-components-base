/* SPDX-License-Identifier: Apache-2.0 */
/* T07 one-layer synonym query expansion engine (local TSV table, no network). */
#include "query_internal.h"
#include "holo/json.h"
#include "holo/sha256.h"
#include "holo/io.h"
#include "holo/text_analysis.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdarg.h>

typedef struct SynRule { char *source,*target,*direction,*domain,*rule_id,*origin; double weight; } SynRule;
typedef struct SynDict { SynRule *r; size_t n, cap; char digest[72]; } SynDict;
typedef struct RuleIds { const char **ids; size_t count, cap; } RuleIds;
typedef struct Alt { unsigned char *term; size_t len; double weight; RuleIds rules; } Alt;
typedef struct Group { unsigned char *orig; size_t olen; Alt *a; size_t an, acap; } Group;
typedef struct SBuf { char *p; size_t len, cap; } SBuf;
typedef struct SRow { uint64_t source_row; char *text; size_t len; } SRow;

static int sb_grow(SBuf *b, size_t need) {
    if (b->len + need + 1 <= b->cap) return 0;
    size_t nc = b->cap ? b->cap * 2 : 1024;
    while (nc < b->len + need + 1) nc *= 2;
    char *np = (char *)realloc(b->p, nc); if (!np) return -1;
    b->p = np; b->cap = nc; return 0;
}
static int sb_addn(SBuf *b, const char *s, size_t n) { if (sb_grow(b, n)) return -1; memcpy(b->p + b->len, s, n); b->len += n; b->p[b->len] = 0; return 0; }
static int sb_add(SBuf *b, const char *s) { return sb_addn(b, s, strlen(s)); }
static int sb_printf(SBuf *b, const char *fmt, ...) {
    char tmp[1024]; va_list ap; va_start(ap, fmt); int n = vsnprintf(tmp, sizeof(tmp), fmt, ap); va_end(ap);
    if (n < 0) return -1;
    if ((size_t)n < sizeof(tmp)) return sb_addn(b, tmp, (size_t)n);
    char *big = (char *)malloc((size_t)n + 1); if (!big) return -1;
    va_start(ap, fmt); vsnprintf(big, (size_t)n + 1, fmt, ap); va_end(ap);
    int rc = sb_addn(b, big, (size_t)n); free(big); return rc;
}
static int sb_json(SBuf *b, const char *s, size_t n) {
    if (sb_add(b, "\"") != 0) return -1;
    static const char *hx = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"') { if (sb_add(b, "\\\"") != 0) return -1; }
        else if (c == '\\') { if (sb_add(b, "\\\\") != 0) return -1; }
        else if (c == '\n') { if (sb_add(b, "\\n") != 0) return -1; }
        else if (c == '\r') { if (sb_add(b, "\\r") != 0) return -1; }
        else if (c == '\t') { if (sb_add(b, "\\t") != 0) return -1; }
        else if (c < 0x20) { char u[7] = {'\\','u','0','0',hx[c>>4],hx[c&15],0}; if (sb_addn(b, u, 6) != 0) return -1; }
        else if (sb_addn(b, (char *)&c, 1) != 0) return -1;
    }
    return sb_add(b, "\"");
}
static char *dup_n(const char *s, size_t n) { char *p = (char *)malloc(n + 1); if (!p) return NULL; memcpy(p, s, n); p[n] = 0; return p; }
static char *read_all(const char *path, size_t *out) { FILE *f = holo_fopen(path, "rb"); if (!f) return NULL; fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET); if(sz<0){fclose(f);return NULL;} char*b=(char*)malloc((size_t)sz+1); if(!b){fclose(f);return NULL;} size_t n=fread(b,1,(size_t)sz,f); fclose(f); b[n]=0; *out=n; return b; }

typedef struct SynNorm { unsigned char *s; size_t n, np; HoloTextPoint *pts; } SynNorm;
static void syn_norm_free(SynNorm *x){free(x->s);free(x->pts);memset(x,0,sizeof(*x));}
static int syn_norm_make(int profile,const unsigned char *in,size_t n,SynNorm *out){
    memset(out,0,sizeof(*out));
    if(profile==0){
        out->s=(unsigned char*)malloc(n+1);if(!out->s)return -1;if(n)memcpy(out->s,in,n);out->s[n]=0;out->n=n;return 0;
    }
    HoloTextAnalysis a;char err[128];if(holo_text_analyze(in,n,(HoloTextProfile)profile,&a,err,sizeof(err))!=0)return -1;
    out->s=a.text;out->n=a.length;out->pts=a.points;out->np=a.point_count;return 0;
}
static int syn_ascii_word(unsigned char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_';}
static void syn_map_original(const SynNorm *d,size_t p,size_t len,size_t *os,size_t *oe){
    *os=p;*oe=p+len;if(!d->pts||d->np==0)return;size_t lo=(size_t)-1,hi=0;int any=0;
    for(size_t i=0;i<d->np;i++){const HoloTextPoint *pt=&d->pts[i];if(pt->analysis_end<=p||pt->analysis_start>=p+len)continue;if(pt->original_start<lo)lo=pt->original_start;if(pt->original_end>hi)hi=pt->original_end;any=1;}
    if(any){*os=lo;*oe=hi;}
}
static int syn_count_profile(int profile,const char *doc,size_t dl,const char *term,size_t tl,unsigned int *count,size_t *first_os,size_t *first_oe){
    *count=0;if(first_os)*first_os=(size_t)-1;if(first_oe)*first_oe=0;if(tl==0||dl==0)return 0;
    SynNorm d,t;memset(&d,0,sizeof(d));memset(&t,0,sizeof(t));
    if(syn_norm_make(profile,(const unsigned char*)doc,dl,&d)!=0)return -1;
    if(syn_norm_make(profile,(const unsigned char*)term,tl,&t)!=0){syn_norm_free(&d);return -1;}
    if(t.n==0||t.n>d.n){syn_norm_free(&d);syn_norm_free(&t);return 0;}
    int wl=syn_ascii_word(t.s[0]),wr=syn_ascii_word(t.s[t.n-1]);
    for(size_t p=0;p+t.n<=d.n;p++){
        if(memcmp(d.s+p,t.s,t.n)!=0)continue;
        if(wl&&p>0&&syn_ascii_word(d.s[p-1]))continue;
        if(wr&&p+t.n<d.n&&syn_ascii_word(d.s[p+t.n]))continue;
        if((*count)==0){size_t os=0,oe=0;syn_map_original(&d,p,t.n,&os,&oe);if(first_os)*first_os=os;if(first_oe)*first_oe=oe;}
        (*count)++;
    }
    syn_norm_free(&d);syn_norm_free(&t);return 0;
}
static int syn_norm_equal(int profile,const char *a,size_t an,const char *b,size_t bn){
    SynNorm x,y;memset(&x,0,sizeof(x));memset(&y,0,sizeof(y));
    if(syn_norm_make(profile,(const unsigned char*)a,an,&x)!=0)return 0;
    if(syn_norm_make(profile,(const unsigned char*)b,bn,&y)!=0){syn_norm_free(&x);return 0;}
    int eq=x.n==y.n&&(x.n==0||memcmp(x.s,y.s,x.n)==0);syn_norm_free(&x);syn_norm_free(&y);return eq;
}
static int syn_norm_contains(int profile,const char *hay,size_t hn,const char *needle,size_t nn){
    SynNorm h,n;memset(&h,0,sizeof(h));memset(&n,0,sizeof(n));
    if(syn_norm_make(profile,(const unsigned char*)hay,hn,&h)!=0)return 0;
    if(syn_norm_make(profile,(const unsigned char*)needle,nn,&n)!=0){syn_norm_free(&h);return 0;}
    int found=0;if(n.n>0&&n.n<=h.n)for(size_t i=0;i+n.n<=h.n;i++)if(memcmp(h.s+i,n.s,n.n)==0){found=1;break;}
    syn_norm_free(&h);syn_norm_free(&n);return found;
}
int holo_synonym_normalize_utf8(const unsigned char *in,size_t n,int profile,unsigned char **out,size_t *out_len,char *error,size_t error_len){
    if(!out||!out_len){if(error&&error_len)snprintf(error,error_len,"invalid synonym normalization output");return -1;}
    *out=NULL;*out_len=0;SynNorm x;memset(&x,0,sizeof(x));
    if(syn_norm_make(profile,in?in:(const unsigned char*)"",in?n:0,&x)!=0){if(error&&error_len)snprintf(error,error_len,"cannot normalize synonym text under requested profile");return -1;}
    *out=x.s;*out_len=x.n;free(x.pts);return 0;
}
void holo_synonym_bytes_free(void *p){free(p);}
int holo_synonym_normalize_tsv(const unsigned char *in,size_t n,int profile,unsigned char **out,size_t *out_len,char *error,size_t error_len){
    if(!out||!out_len){if(error&&error_len)snprintf(error,error_len,"invalid synonym TSV normalization output");return -1;}
    *out=NULL;*out_len=0;SBuf o={0};size_t pos=0;
    while(pos<n){
        size_t le=pos;while(le<n&&in[le]!='\n')le++;size_t next=le<n?le+1:n;
        const unsigned char *line=in+pos;size_t ln=le-pos;
        if(ln==0||line[0]=='#'){if(sb_addn(&o,(const char*)line,next-pos)!=0)goto oom;pos=next;continue;}
        const unsigned char *t1=(const unsigned char*)memchr(line,'\t',ln);
        const unsigned char *t2=t1?(const unsigned char*)memchr(t1+1,'\t',ln-(size_t)(t1+1-line)):NULL;
        if(!t1||!t2){if(sb_addn(&o,(const char*)line,next-pos)!=0)goto oom;pos=next;continue;}
        SynNorm a,b;memset(&a,0,sizeof(a));memset(&b,0,sizeof(b));
        if(syn_norm_make(profile,line,(size_t)(t1-line),&a)!=0||syn_norm_make(profile,t1+1,(size_t)(t2-(t1+1)),&b)!=0){syn_norm_free(&a);syn_norm_free(&b);free(o.p);if(error&&error_len)snprintf(error,error_len,"cannot normalize synonym table field under requested profile");return -1;}
        int bad=sb_addn(&o,(const char*)a.s,a.n)!=0||sb_addn(&o,"\t",1)!=0||sb_addn(&o,(const char*)b.s,b.n)!=0||sb_addn(&o,(const char*)t2,(size_t)((in+next)-t2))!=0;
        syn_norm_free(&a);syn_norm_free(&b);if(bad)goto oom;pos=next;
    }
    *out=(unsigned char*)(o.p?o.p:dup_n("",0));*out_len=o.len;return 0;
oom:
    free(o.p);if(error&&error_len)snprintf(error,error_len,"out of memory normalizing synonym table");return -1;
}
static int syn_has_term_separator(const char *q){
    if(!q)return 0;for(const unsigned char *p=(const unsigned char*)q;*p;p++){
        if(*p==' '||*p=='\t'||*p=='\r'||*p=='\n'||*p=='\v'||*p=='\f')return 1;
        if(p[0]==0xE3&&p[1]==0x80&&p[2]==0x80)return 1;
        if(p[0]==0xC2&&p[1]==0xA0)return 1;
    }
    return 0;
}
static int syn_has_wide_separator(const char *q){
    if(!q)return 0;for(const unsigned char *p=(const unsigned char*)q;*p;p++){
        if(p[0]==0xE3&&p[1]==0x80&&p[2]==0x80)return 1;
        if(p[0]==0xC2&&p[1]==0xA0)return 1;
    }
    return 0;
}
static int syn_phrase_text(const char *s){
    if(!s)return 0;if(strchr(s,' ')!=NULL)return 1;
    if(strlen(s)<=3)return 0;
    for(const unsigned char *p=(const unsigned char*)s;*p;p++)if(*p>=0x80)return 1;
    return 0;
}
static int syn_is_phrase_rule(const SynRule *r){return syn_phrase_text(r->source)||syn_phrase_text(r->target);}

static int load_dict(const char *path, SynDict *d, char *err, size_t errlen) {
    size_t len = 0; char *bytes = read_all(path, &len);
    if (!bytes) { snprintf(err, errlen, "synonym resource unavailable: %s", path); return -1; }
    char hex[65]; holo_sha256_hex(bytes, len, hex); snprintf(d->digest, sizeof(d->digest), "sha256:%s", hex);
    size_t pos = 0;
    while (pos < len) {
        size_t ls = pos; while (pos < len && bytes[pos] != '\n') pos++; size_t le = pos; if (pos < len) pos++;
        if (le > ls && bytes[le-1] == '\r') le--;
        if (le == ls || bytes[ls] == '#') continue;
        size_t fs[7], fe[7]; int nf = 0; size_t p = ls;
        while (nf < 7) { fs[nf] = p; while (p < le && bytes[p] != '\t') p++; fe[nf] = p; nf++; if (p >= le) break; p++; }
        if (nf < 6) { snprintf(err, errlen, "synonym TSV line %lu needs at least 6 tab-separated fields", (unsigned long)ls); free(bytes); return -1; }
        const char *src = bytes + fs[0]; size_t sn = fe[0]-fs[0], tn = fe[1]-fs[1];
        const char *dir = bytes + fs[2]; size_t dn = fe[2]-fs[2];
        const char *dom = bytes + fs[3]; size_t dn2 = fe[3]-fs[3];
        char wbuf[64]; size_t wn = fe[4]-fs[4]; if (wn >= sizeof(wbuf)) wn = sizeof(wbuf)-1; memcpy(wbuf, bytes+fs[4], wn); wbuf[wn]=0;
        double w = strtod(wbuf, NULL);
        if (sn == 0 || tn == 0 || (dn != 4 || memcmp(dir, "both", 4) != 0) && (dn != 7 || memcmp(dir, "forward", 7) != 0) || w <= 0.0 || w > 1.0) {
            snprintf(err, errlen, "invalid synonym rule at line %lu (empty term, direction not both/forward, or weight not in (0,1])", (unsigned long)ls); free(bytes); return -1;
        }
        if (d->n == d->cap) { size_t nc = d->cap ? d->cap*2 : 32; SynRule *nr=(SynRule*)realloc(d->r,nc*sizeof(SynRule)); if(!nr){free(bytes);snprintf(err,errlen,"out of memory loading synonyms");return -1;} d->r=nr; d->cap=nc; }
        SynRule *r = &d->r[d->n++];
        r->source = dup_n(src, sn); r->target = dup_n(bytes+fs[1], tn); r->direction = dup_n(dir, dn); r->domain = dup_n(dom, dn2);
        size_t rn = fe[5]-fs[5]; r->rule_id = dup_n(bytes+fs[5], rn);
        if (nf >= 7) { size_t on = fe[6]-fs[6]; r->origin = dup_n(bytes+fs[6], on); } else r->origin = dup_n("unspecified", 11);
        r->weight = w;
    }
    free(bytes);
    if (d->n == 0) { snprintf(err, errlen, "synonym resource has no rules"); return -1; }
    return 0;
}
static void free_dict(SynDict *d) { for (size_t i=0;i<d->n;i++){free(d->r[i].source);free(d->r[i].target);free(d->r[i].direction);free(d->r[i].domain);free(d->r[i].rule_id);free(d->r[i].origin);} free(d->r); }

/* Borrow dictionary IDs until the results have been serialized. An empty
 * list denotes the original term. No ID doubles as a delimiter or sentinel. */
static int add_rule_id(RuleIds *r, const char *id, char *err, size_t errlen) {
    if (!id) return 0;
    for (size_t i = 0; i < r->count; i++)
        if (strcmp(r->ids[i], id) == 0) return 0;
    if (r->count == r->cap) {
        size_t cap = r->cap ? r->cap * 2 : 4;
        const char **ids = realloc(r->ids, cap * sizeof(*ids));
        if (!ids) { snprintf(err, errlen, "out of memory collecting synonym IDs"); return -1; }
        r->ids = ids;
        r->cap = cap;
    }
    r->ids[r->count++] = id;
    return 0;
}

static void emit_rule_ids(SBuf *out, const RuleIds *r) {
    for (size_t i = 0; i < r->count; i++) {
        if (i) sb_add(out, ",");
        sb_json(out, r->ids[i], strlen(r->ids[i]));
    }
}

static void free_phrases(char **terms, double *weights, RuleIds *rules, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (terms) free(terms[i]);
        if (rules) free(rules[i].ids);
    }
    free(terms);
    free(weights);
    free(rules);
}

static int group_add(Group *g, const unsigned char *term, size_t len, double weight, const char *rid, char *err, size_t errlen, size_t max_per) {
    for (size_t i = 0; i < g->an; i++) if (g->a[i].len == len && memcmp(g->a[i].term, term, len) == 0) {
        if (weight > g->a[i].weight) g->a[i].weight = weight;
        return add_rule_id(&g->a[i].rules, rid, err, errlen);
    }
    if (g->an >= max_per) { snprintf(err, errlen, "synonym expansion limit exceeded for original term (max %lu alternatives)", (unsigned long)max_per); return -1; }
    if (g->an == g->acap) { size_t nc = g->acap ? g->acap*2 : 4; Alt *na=(Alt*)realloc(g->a,nc*sizeof(Alt)); if(!na){snprintf(err,errlen,"out of memory expanding synonyms");return -1;} g->a=na; g->acap=nc; }
    Alt *a = &g->a[g->an++]; memset(a,0,sizeof(*a)); a->term = (unsigned char *)dup_n((const char *)term, len); a->len = len; a->weight = weight;
    if (!a->term) { snprintf(err, errlen, "out of memory expanding synonyms"); return -1; }
    return add_rule_id(&a->rules, rid, err, errlen);
}
static void free_groups(Group *g, size_t n) { for (size_t i=0;i<n;i++){free(g[i].orig); for(size_t k=0;k<g[i].an;k++) { free(g[i].a[k].term); free(g[i].a[k].rules.ids); } free(g[i].a);} free(g); }
static int tok_text(const HqTok *t, const unsigned char **p, size_t *n) { if (t->value) { *p=t->value; *n=t->value_len; } else { *p=(const unsigned char *)t->bytes; *n=t->len; } return 0; }

int holo_synonyms_search_json(const char *bundle_path, const char *table, const char *column,
                              const char *query, const char *dict_path, const char *domain,
                              int profile, int all_terms, int max_per_term, int max_total, int top_k,
                              char **out_json, char *error, size_t error_len) {
    if (error && error_len) error[0] = 0;
    if (out_json) *out_json = NULL;
    if (!bundle_path || !table || !column || !query || !dict_path || !out_json) { snprintf(error,error_len,"invalid synonym search arguments"); return -1; }
    if (top_k <= 0) top_k = 10;
    if (max_per_term <= 0) max_per_term = 16;
    if (max_total <= 0) max_total = 64;
    if (!domain) domain = "*";
    if (strncmp(query, "NOT ", 4) == 0 || query[0] == '-' || syn_has_wide_separator(query)) { snprintf(error,error_len,"negation/boolean combinations are not supported; unsupported mixed phrase/synonym combination or unsupported wide-space separator"); return -1; }
    SynDict dict; memset(&dict, 0, sizeof(dict));
    if (load_dict(dict_path, &dict, error, error_len) != 0) return -1;
    /* Phrase mode only when the whole query equals a phrase rule source. */
    const SynRule *phrase_src = NULL;
    for (size_t i = 0; i < dict.n; i++) {
        const SynRule *rr = &dict.r[i];
        int raw_word = syn_is_phrase_rule(rr);
        if (strcmp(rr->domain, "*") != 0 && strcmp(rr->domain, domain) != 0) continue;
        if (raw_word && (syn_norm_equal(profile,rr->source,strlen(rr->source),query,strlen(query)) || (strcmp(rr->direction, "both") == 0 && syn_norm_equal(profile,rr->target,strlen(rr->target),query,strlen(query))))) { phrase_src = rr; break; }
    }
    if (phrase_src == NULL) {
        for (size_t i = 0; i < dict.n; i++) if (syn_is_phrase_rule(&dict.r[i]) && syn_norm_contains(profile,query,strlen(query),dict.r[i].source,strlen(dict.r[i].source)) && !syn_norm_equal(profile,query,strlen(query),dict.r[i].source,strlen(dict.r[i].source)) && strlen(query) > strlen(dict.r[i].source)) {
            snprintf(error, error_len, "unsupported mixed phrase/synonym combination; phrase expansion supports only a whole-query phrase");
            free_dict(&dict); return -1;
        }
    }
    HqTokList qt;
    if (hq_tokenize_env_ts(profile, NULL, NULL, HQ_TOKEN_ROLE_QUERY, (const unsigned char *)query, strlen(query), &qt, error, error_len) != 0) { free_dict(&dict); return -1; }
    if (qt.count == 0) { hq_tok_list_free(&qt); free_dict(&dict); snprintf(error,error_len,"full-text query has no tokens"); return -1; }
    size_t ngroups = 0; Group *groups = NULL; char **phrase_terms = NULL; double *phrase_weights = NULL; RuleIds *phrase_rules = NULL; size_t nphrase = 0;
    size_t total_alt = 0;
    if (phrase_src != NULL) {
        /* collect all active rules with the same source into alternatives */
        for (size_t i = 0; i < dict.n; i++) { const SynRule *r = &dict.r[i]; int act = syn_norm_equal(profile,r->source,strlen(r->source),query,strlen(query)) || (strcmp(r->direction, "both") == 0 && syn_norm_equal(profile,r->target,strlen(r->target),query,strlen(query))); if (!act) continue;
            if (strcmp(r->domain, "*") != 0 && strcmp(r->domain, domain) != 0) continue;
            nphrase++;
        }
        nphrase++; /* slot for the original exact query term */
        if (nphrase == 0) { hq_tok_list_free(&qt); free_dict(&dict); snprintf(error,error_len,"no active synonym rule for phrase"); return -1; }
        phrase_terms = calloc(nphrase, sizeof(*phrase_terms));
        phrase_weights = calloc(nphrase, sizeof(*phrase_weights));
        phrase_rules = calloc(nphrase, sizeof(*phrase_rules));
        if (!phrase_terms || !phrase_weights || !phrase_rules) goto phrase_oom;
        size_t k = 1;
        phrase_terms[0] = dup_n(query, strlen(query));
        if (!phrase_terms[0]) goto phrase_oom;
        phrase_weights[0] = 1.0;
        for (size_t i = 0; i < dict.n && k < nphrase; i++) { const SynRule *r = &dict.r[i]; int src_eq=syn_norm_equal(profile,r->source,strlen(r->source),query,strlen(query)); int act = src_eq || (strcmp(r->direction, "both") == 0 && syn_norm_equal(profile,r->target,strlen(r->target),query,strlen(query))); if (!act) continue; if (strcmp(r->domain,"*") != 0 && strcmp(r->domain,domain) != 0) continue;
            const char *alt = src_eq ? r->target : r->source;
            if (syn_norm_equal(profile,alt,strlen(alt),query,strlen(query))) continue;
            int dup = 0; size_t dupz = 0; for (size_t z = 0; z < k; z++) if (syn_norm_equal(profile,phrase_terms[z],strlen(phrase_terms[z]),alt,strlen(alt))) { dup = 1; dupz = z; break; }
            if (dup) {
                if (r->weight > phrase_weights[dupz]) phrase_weights[dupz] = r->weight;
                if (add_rule_id(&phrase_rules[dupz], r->rule_id, error, error_len)) goto phrase_oom;
                continue;
            }
            phrase_terms[k] = dup_n(alt, strlen(alt));
            phrase_weights[k] = r->weight;
            if (!phrase_terms[k] || add_rule_id(&phrase_rules[k], r->rule_id, error, error_len)) goto phrase_oom;
            k++;
        }
        nphrase = k;
        if ((int)nphrase > max_per_term || (int)nphrase > max_total) {
            free_phrases(phrase_terms, phrase_weights, phrase_rules, nphrase);
            hq_tok_list_free(&qt); free_dict(&dict);
            snprintf(error, error_len, "synonym expansion limit exceeded for phrase (max %d alternatives per query)", max_total < max_per_term ? max_total : max_per_term);
            return -1;
        }
    } else {
        /* unique original query tokens */
        for (size_t i = 0; i < qt.count; i++) {
            const unsigned char *tp = NULL; size_t tn = 0; tok_text(&qt.items[i], &tp, &tn);
            int exists = 0; for (size_t k = 0; k < ngroups; k++) if (groups[k].olen == tn && memcmp(groups[k].orig, tp, tn) == 0) { exists = 1; break; }
            if (exists) continue;
            Group *ng = (Group *)realloc(groups, (ngroups + 1) * sizeof(Group)); if (!ng) { free_groups(groups, ngroups); hq_tok_list_free(&qt); free_dict(&dict); snprintf(error,error_len,"out of memory"); return -1; }
            groups = ng; Group *g = &groups[ngroups++]; memset(g, 0, sizeof(*g)); g->orig = (unsigned char *)dup_n((const char *)tp, tn); g->olen = tn;
            if (ngroups > max_total) { free_groups(groups, ngroups); hq_tok_list_free(&qt); free_dict(&dict); snprintf(error,error_len,"synonym expansion limit exceeded (max %d original terms per query)", max_total); return -1; }
            if (group_add(g, tp, tn, 1.0, NULL, error, error_len, max_per_term) != 0) { free_groups(groups, ngroups); hq_tok_list_free(&qt); free_dict(&dict); return -1; }
            total_alt++;
        }
        /* one-layer alternatives from rules */
        for (size_t r = 0; r < dict.n; r++) {
            const SynRule *rule = &dict.r[r];
            if (syn_is_phrase_rule(rule)) continue; /* phrase rules handled in phrase mode */
            if (strcmp(rule->domain, "*") != 0 && strcmp(rule->domain, domain) != 0) continue;
            for (size_t gi = 0; gi < ngroups; gi++) {
                Group *g = &groups[gi];
                const char *alt_src = NULL, *alt_tgt = NULL;
                if (strcmp(rule->direction, "forward") == 0) { if (syn_norm_equal(profile,rule->source,strlen(rule->source),(const char*)g->orig,g->olen)) { alt_src=rule->source; alt_tgt=rule->target; } }
                else { if (syn_norm_equal(profile,rule->source,strlen(rule->source),(const char*)g->orig,g->olen)) { alt_src=rule->source; alt_tgt=rule->target; } else if (syn_norm_equal(profile,rule->target,strlen(rule->target),(const char*)g->orig,g->olen)) { alt_src=rule->target; alt_tgt=rule->source; } }
                if (!alt_tgt) continue;
                if (syn_norm_equal(profile,alt_src,strlen(alt_src),alt_tgt,strlen(alt_tgt))) continue; /* self-reference dropped */
                int is_orig = 0; for (size_t gi2 = 0; gi2 < ngroups; gi2++) if (syn_norm_equal(profile,alt_tgt,strlen(alt_tgt),(const char*)groups[gi2].orig,groups[gi2].olen)) { is_orig = 1; break; }
                if (is_orig) continue; /* avoids duplicate/cyclic groups from original terms */
                size_t before = g->an;
                if (group_add(g, (const unsigned char *)alt_tgt, strlen(alt_tgt), rule->weight, rule->rule_id, error, error_len, max_per_term) != 0) { free_groups(groups, ngroups); hq_tok_list_free(&qt); free_dict(&dict); return -1; }
                total_alt += g->an - before;
                if ((int)total_alt > max_total) { free_groups(groups, ngroups); hq_tok_list_free(&qt); free_dict(&dict); snprintf(error,error_len,"synonym expansion limit exceeded (max %d total alternatives per query)", max_total); return -1; }
            }
        }
    }
    hq_tok_list_free(&qt);
    /* Open bundle and scan text rows via query engine. */
    HoloQueryCatalog *cat = holo_query_catalog_new(); char berr[512];
    if (!cat || holo_query_catalog_add_bundle(cat, NULL, bundle_path, berr, sizeof(berr)) != 0) { free_groups(groups, ngroups); free_phrases(phrase_terms, phrase_weights, phrase_rules, nphrase); free_dict(&dict); snprintf(error,error_len,"cannot open bundle: %s",berr); if(cat) holo_query_catalog_free(cat); return -1; }
    SBuf sql = {0}; sb_add(&sql, "SELECT "); sb_add(&sql, "\""); sb_add(&sql, column); sb_add(&sql, "\" FROM \""); sb_add(&sql, table); sb_add(&sql, "\"");
    char *sqlz = dup_n(sql.p, sql.len); free(sql.p);
    HoloQueryCursor *cur = holo_query_open(cat, sqlz, berr, sizeof(berr)); free(sqlz);
    if (!cur) { holo_query_catalog_free(cat); free_groups(groups, ngroups); free_phrases(phrase_terms, phrase_weights, phrase_rules, nphrase); free_dict(&dict); snprintf(error,error_len,"cannot open table/column: %s",berr); return -1; }
    uint64_t source_row = 0;
    SRow *rows = NULL; size_t nr = 0, capr = 0; char *rb = (char *)malloc(4*1024*1024);
    for (;;) { int st = holo_query_next(cur, rb, 4*1024*1024, berr, sizeof(berr)); if (st < 0) { snprintf(error,error_len,"scan failed: %s",berr); break; } if (st == 0) break;
        HoloJson *rj = holo_json_parse(rb, strlen(rb), berr, sizeof(berr)); if (!rj) { snprintf(error,error_len,"invalid row JSON"); break; }
        const HoloJsonValue *ro = holo_json_root(rj); const HoloJsonValue *tv = holo_json_get(ro, column);
        if (tv && holo_json_type(tv) == HOLO_JSON_STRING) { size_t tl=0; const char *tx=holo_json_get_string(tv,&tl); if (nr==capr){size_t nc=capr?capr*2:64; SRow *nn=(SRow*)realloc(rows,nc*sizeof(SRow)); if(!nn){snprintf(error,error_len,"out of memory rows"); holo_json_free(rj); break;} rows=nn; capr=nc;} rows[nr].text=dup_n(tx,tl); rows[nr].len=tl; rows[nr].source_row=source_row; nr++; }
        source_row++;
        holo_json_free(rj);
    }
    free(rb); holo_query_close(cur);
    if (error && error_len && error[0]) { for(size_t i=0;i<nr;i++) free(rows[i].text); free(rows); holo_query_catalog_free(cat); free_groups(groups,ngroups); free_phrases(phrase_terms,phrase_weights,phrase_rules,nphrase); free_dict(&dict); return -1; }
    /* Pass 1: corpus stats for all alternative tokens/phrase strings. */
    size_t N = 0; double dl_sum = 0;
    size_t *df = NULL; size_t ndf = 0;
    if (ngroups > 0) { for(size_t gi=0;gi<ngroups;gi++) ndf += groups[gi].an; df=(size_t*)calloc(ndf?ndf:1,sizeof(size_t)); }
    else ndf = nphrase, df=(size_t*)calloc(ndf?ndf:1,sizeof(size_t));
    for (size_t ri = 0; ri < nr; ri++) {
        HqTokList doc; if (hq_tokenize_env_ts(profile, NULL, NULL, HQ_TOKEN_ROLE_DOC, (const unsigned char *)rows[ri].text, rows[ri].len, &doc, berr, sizeof(berr)) != 0) { continue; }
        N++; dl_sum += (double)doc.count;
        if (groups) { size_t off=0; for(size_t gi=0;gi<ngroups;gi++){ for(size_t ai=0;ai<groups[gi].an;ai++){ unsigned int occ=0; if(syn_count_profile(profile,rows[ri].text,rows[ri].len,(const char*)groups[gi].a[ai].term,groups[gi].a[ai].len,&occ,NULL,NULL)==0 && occ>0) df[off+ai]++; } off+=groups[gi].an; } }
        else { for(size_t pi=0;pi<nphrase;pi++){ unsigned int oc=0; if(syn_count_profile(profile,rows[ri].text,rows[ri].len,phrase_terms[pi],strlen(phrase_terms[pi]),&oc,NULL,NULL)==0&&oc>0) df[pi]++; } }
        hq_tok_list_free(&doc);
    }
    double avgdl = N ? dl_sum/(double)N : 0.0; const double k1=1.2, b=0.75;
    /* Pass 2: score rows; collect candidate structs. */
    typedef struct Res { size_t ri; double score; int exact; char *detail; } Res;
    Res *res = NULL; size_t nres=0, capres=0;
    for (size_t ri = 0; ri < nr; ri++) {
        HqTokList doc; if (hq_tokenize_env_ts(profile, NULL, NULL, HQ_TOKEN_ROLE_DOC, (const unsigned char *)rows[ri].text, rows[ri].len, &doc, berr, sizeof(berr)) != 0) continue;
        double score=0; int matched_groups=0; int any_exact=0; SBuf detail={0}; sb_add(&detail, "[");
        if (groups) {
            size_t off=0;
            for (size_t gi=0; gi<ngroups; gi++) {
                double best=0; int best_ai=-1; int best_tf=0;
                for (size_t ai=0; ai<groups[gi].an; ai++) {
                    unsigned int tf=0; (void)syn_count_profile(profile,rows[ri].text,rows[ri].len,(const char*)groups[gi].a[ai].term,groups[gi].a[ai].len,&tf,NULL,NULL);
                    if(tf>0){ double idf=log(1.0+((double)N-(double)df[off+ai]+0.5)/((double)df[off+ai]+0.5)); double denom=(double)tf+k1*(1.0-b+b*((double)doc.count/(avgdl>0?avgdl:1.0))); double sc=idf*(double)tf*(k1+1.0)/denom*groups[gi].a[ai].weight; if(sc>best){best=sc;best_ai=(int)ai;best_tf=tf;} }
                }
                if (best_ai >= 0) {
                    matched_groups++; score += best;
                    Alt *a=&groups[gi].a[best_ai]; int is_exact = a->rules.count == 0; if(is_exact) any_exact=1;
                    if (detail.len > 1) sb_add(&detail, ","); sb_add(&detail, "{\"original\":"); sb_json(&detail,(const char*)groups[gi].orig,groups[gi].olen);
                    sb_add(&detail, ",\"matched_term\":"); sb_json(&detail,(const char*)a->term,a->len);
                    sb_add(&detail, ",\"matched_original\":"); sb_add(&detail,is_exact?"true":"false");
                    sb_printf(&detail, ",\"weight\":%.6g,\"rule_ids\":[", a->weight);
                    emit_rule_ids(&detail, &a->rules);
                    sb_add(&detail, "],\"reason\":"); sb_json(&detail,is_exact?"exact":"synonym",is_exact?5:7);
                    sb_add(&detail, "}");
                }
                off += groups[gi].an;
            }
            if (all_terms ? (matched_groups < (int)ngroups) : (matched_groups == 0)) { hq_tok_list_free(&doc); free(detail.p); continue; }
        } else {
            /* phrase mode: count occurrences of each phrase alternative */
            int matched=0; int best_pi=-1; double best_sc=0;
            for (size_t pi=0; pi<nphrase; pi++) { unsigned int occ=0; (void)syn_count_profile(profile,rows[ri].text,rows[ri].len,phrase_terms[pi],strlen(phrase_terms[pi]),&occ,NULL,NULL); if(occ>0){ double idf=log(1.0+((double)N-(double)df[pi]+0.5)/((double)df[pi]+0.5)); double denom=(double)occ+k1*(1.0-b+b*((double)doc.count/(avgdl>0?avgdl:1.0))); double sc=idf*(double)occ*(k1+1.0)/denom*phrase_weights[pi]; if(sc>best_sc){best_sc=sc;best_pi=(int)pi;} } }
            if (best_pi < 0) { hq_tok_list_free(&doc); free(detail.p); continue; }
            score=best_sc; matched=1;
            int is_exact = best_pi == 0; any_exact=is_exact;
            sb_add(&detail, "{\"original\":"); sb_json(&detail,query,strlen(query)); sb_add(&detail, ",\"matched_term\":"); sb_json(&detail,phrase_terms[best_pi],strlen(phrase_terms[best_pi]));
            sb_add(&detail, ",\"matched_original\":"); sb_add(&detail,is_exact?"true":"false"); sb_printf(&detail, ",\"weight\":%.6g,\"rule_ids\":[", phrase_weights[best_pi]);
            emit_rule_ids(&detail, &phrase_rules[best_pi]);
            sb_add(&detail, "],\"reason\":"); sb_json(&detail,is_exact?"exact":"synonym",is_exact?5:7); sb_add(&detail, "}");
        }
        sb_add(&detail, "]");
        if (nres == capres) { size_t nc=capres?capres*2:64; Res *nn=(Res*)realloc(res,nc*sizeof(Res)); if(!nn){free(detail.p); hq_tok_list_free(&doc); break;} res=nn; capres=nc; }
        res[nres].ri=ri; res[nres].score=score; res[nres].exact=any_exact; res[nres].detail=detail.p; nres++;
        hq_tok_list_free(&doc);
    }
    /* Sort exact first, score desc, row index asc. */
    for (size_t i=0;i<nres;i++) for (size_t j=i+1;j<nres;j++) { Res *a=&res[i], *b=&res[j]; int swap=0; if(a->exact!=b->exact) swap=a->exact<b->exact; else if(a->score!=b->score) swap=a->score<b->score; else swap=a->ri>b->ri; if(swap){Res t=*a;*a=*b;*b=t;} }
    SBuf out={0}; sb_add(&out,"{\"contract\":\"holo.synonym.search.v1\",\"resource\":{\"path\":"); sb_json(&out,dict_path,strlen(dict_path)); sb_printf(&out,",\"sha256\":\"%s\",\"rules\":%lu},\"query\":", dict.digest, (unsigned long)dict.n); sb_json(&out,query,strlen(query));
    sb_printf(&out,",\"domain\":"); sb_json(&out,domain,strlen(domain)); sb_printf(&out,",\"mode\":\"%s\",\"returned\":%lu,\"total_matches\":%lu,\"results\":[", all_terms?"all":"any", (unsigned long)(nres<(size_t)top_k?nres:(size_t)top_k), (unsigned long)nres);
    size_t printed=0; for (size_t i=0;i<nres && printed<(size_t)top_k;i++,printed++){ if(printed) sb_add(&out,","); sb_printf(&out,"{\"row_index\":%llu,\"text\":", (unsigned long long)rows[res[i].ri].source_row); sb_json(&out,rows[res[i].ri].text,rows[res[i].ri].len); sb_printf(&out,",\"score\":%.17g,\"exact_match\":%s,\"groups\":%s}", res[i].score, res[i].exact?"true":"false", res[i].detail); }
    sb_add(&out,"]}"); *out_json=out.p;
    for(size_t i=0;i<nres;i++) free(res[i].detail); free(res); for(size_t i=0;i<nr;i++) free(rows[i].text); free(rows); free_groups(groups,ngroups); free_phrases(phrase_terms, phrase_weights, phrase_rules, nphrase); free_dict(&dict); holo_query_catalog_free(cat); return 0;
phrase_oom:
    free_phrases(phrase_terms, phrase_weights, phrase_rules, nphrase);
    hq_tok_list_free(&qt);
    free_dict(&dict);
    snprintf(error, error_len, "out of memory collecting synonym alternatives");
    return -1;
}

/* Formal product path backed by the runtime ABI 4 synonym operator.  The
 * plugin owns table validation and one-layer expansion; the host owns bundle
 * access and occurrence-based ranking/evidence.  `terms` is the framed
 * `expand` response [u32 count][u32 len + target ...]; the original query is
 * always retained as exact term 0. */
typedef struct STerm { const unsigned char *s; size_t n; int is_original; double weight; char **rule_ids; size_t rule_count; } STerm;
typedef struct STermRes { uint64_t ridx; char *text; size_t tlen; double score; int exact; size_t best_ci; size_t best_off; size_t best_oend; unsigned int *occ; } STermRes;
static unsigned int st_count_occ(const char *text,size_t tl,const unsigned char *needle,size_t nl,size_t *first){
    if(first)*first=(size_t)-1;
    if(nl==0||nl>tl)return 0;
    unsigned int occ=0;
    for(size_t p=0;p+nl<=tl;p++){
        if(memcmp((const unsigned char*)text+p,needle,nl)==0){if(first&&*first==(size_t)-1)*first=p;occ++;}
    }
    return occ;
}
static int st_res_cmp(const void *pa,const void *pb){
    const STermRes *a=(const STermRes*)pa,*b=(const STermRes*)pb;
    if(a->exact!=b->exact)return a->exact>b->exact?-1:1;
    if(a->score!=b->score)return a->score>b->score?-1:1;
    if(a->ridx!=b->ridx)return a->ridx<b->ridx?-1:1;
    return 0;
}
int holo_synonyms_terms_search_json(const char *bundle_path,const char *table,const char *column,
                                    const char *query,const char *domain,const unsigned char *terms,size_t terms_len,
                                    int profile,int all_terms,int detailed,const char *table_sha256,int top_k,char **out_json,char *error,size_t error_len){
    if(error&&error_len)error[0]=0;if(out_json)*out_json=NULL;
    if(!bundle_path||!table||!column||!query||!terms||terms_len<4||!out_json){snprintf(error,error_len,"invalid synonym plugin search arguments");return -1;}
    if(syn_has_term_separator(query)){snprintf(error,error_len,"multi-term synonym query is not supported by the single-term plugin protocol; use one query term");return -1;}
    if(!domain)domain="*";
    if(top_k<=0)top_k=10;
    uint32_t declared=0;memcpy(&declared,terms,4);
    if(declared>64){snprintf(error,error_len,"synonym plugin expansion count exceeds limit");return -1;}
    size_t nt=(size_t)declared+1;
    STerm *tv=(STerm*)calloc(nt,sizeof(STerm));
    unsigned long *df=(unsigned long*)calloc(nt,sizeof(unsigned long));
    if(!tv||!df){free(tv);free(df);snprintf(error,error_len,"out of memory parsing synonym plugin response");return -1;}
    tv[0].s=(const unsigned char*)query;tv[0].n=strlen(query);tv[0].is_original=1;tv[0].weight=1.0;
    size_t off=4;
    for(uint32_t i=0;i<declared;i++){
        if(off+4>terms_len){snprintf(error,error_len,"malformed synonym plugin response frame");free(tv);free(df);return -1;}
        uint32_t n=0;memcpy(&n,terms+off,4);off+=4;
        if(n==0||off+n>terms_len){snprintf(error,error_len,"malformed synonym plugin response item");free(tv);free(df);return -1;}
        tv[i+1].s=terms+off;tv[i+1].n=n;off+=n;tv[i+1].weight=1.0;
        if(detailed){
            if(off+12>terms_len){snprintf(error,error_len,"malformed detailed synonym metadata");free(tv);free(df);return -1;}
            double w=0;memcpy(&w,terms+off,8);off+=8;
            uint32_t rc=0;memcpy(&rc,terms+off,4);off+=4;
            if(!isfinite(w)||w<=0.0||w>1.0||rc>256){snprintf(error,error_len,"invalid synonym metadata weight/rule count");free(tv);free(df);return -1;}
            tv[i+1].weight=w;tv[i+1].rule_count=rc;
            if(rc){tv[i+1].rule_ids=(char**)calloc(rc,sizeof(char*));if(!tv[i+1].rule_ids){snprintf(error,error_len,"out of memory synonym rule metadata");free(tv);free(df);return -1;}}
            for(uint32_t r=0;r<rc;r++){
                if(off+4>terms_len){snprintf(error,error_len,"truncated synonym rule id");free(tv);free(df);return -1;}
                uint32_t rl=0;memcpy(&rl,terms+off,4);off+=4;
                if(rl==0||off+rl>terms_len){snprintf(error,error_len,"invalid synonym rule id");free(tv);free(df);return -1;}
                tv[i+1].rule_ids[r]=dup_n((const char*)terms+off,rl);off+=rl;
            }
        }
    }
    if(off!=terms_len){snprintf(error,error_len,"trailing bytes in synonym plugin response");free(tv);free(df);return -1;}
    HoloQueryCatalog *cat=holo_query_catalog_new();char berr[512];
    if(!cat||holo_query_catalog_add_bundle(cat,NULL,bundle_path,berr,sizeof(berr))!=0){snprintf(error,error_len,"cannot open bundle: %s",berr);if(cat)holo_query_catalog_free(cat);free(tv);free(df);return -1;}
    SBuf sql={0};sb_add(&sql,"SELECT \"");sb_add(&sql,column);sb_add(&sql,"\" FROM \"");sb_add(&sql,table);sb_add(&sql,"\"");
    char *sqlz=dup_n(sql.p,sql.len);free(sql.p);
    char *rb=(char*)malloc(4*1024*1024);
    if(!rb){free(sqlz);holo_query_catalog_free(cat);free(tv);free(df);snprintf(error,error_len,"out of memory row buffer");return -1;}
    /* Pass 1: corpus N and document frequency for original + expansions. */
    HoloQueryCursor *cur=holo_query_open(cat,sqlz,berr,sizeof(berr));
    if(!cur){free(rb);free(sqlz);holo_query_catalog_free(cat);free(tv);free(df);snprintf(error,error_len,"cannot open table/column: %s",berr);return -1;}
    size_t N=0;
    for(;;){
        int st=holo_query_next(cur,rb,4*1024*1024,berr,sizeof(berr));
        if(st<0){holo_query_close(cur);free(rb);free(sqlz);holo_query_catalog_free(cat);free(tv);free(df);snprintf(error,error_len,"scan failed: %s",berr);return -1;}
        if(st==0)break;
        HoloJson *rj=holo_json_parse(rb,strlen(rb),berr,sizeof(berr));if(!rj)continue;
        const HoloJsonValue *ro=holo_json_root(rj);const HoloJsonValue *textv=holo_json_get(ro,column);
        if(textv&&holo_json_type(textv)==HOLO_JSON_STRING){
            size_t tl=0;const char *tx=holo_json_get_string(textv,&tl);N++;
            for(size_t ti=0;ti<nt;ti++){unsigned int oc=0;if(syn_count_profile(profile,tx,tl,(const char*)tv[ti].s,tv[ti].n,&oc,NULL,NULL)==0&&oc>0)df[ti]++;}
        }
        holo_json_free(rj);
    }
    holo_query_close(cur);
    /* Pass 2: score matching rows with tf-weighted IDF and keep evidence. */
    cur=holo_query_open(cat,sqlz,berr,sizeof(berr));
    if(!cur){free(rb);free(sqlz);holo_query_catalog_free(cat);free(tv);free(df);snprintf(error,error_len,"cannot reopen table/column: %s",berr);return -1;}
    STermRes *res=NULL;size_t nres=0,capres=0;uint64_t ridx=0;int failed=0;
    for(;;){
        int st=holo_query_next(cur,rb,4*1024*1024,berr,sizeof(berr));
        if(st<0){snprintf(error,error_len,"scan failed: %s",berr);failed=1;break;}
        if(st==0)break;
        HoloJson *rj=holo_json_parse(rb,strlen(rb),berr,sizeof(berr));if(!rj){snprintf(error,error_len,"invalid row JSON");failed=1;break;}
        const HoloJsonValue *ro=holo_json_root(rj);const HoloJsonValue *textv=holo_json_get(ro,column);
        if(textv&&holo_json_type(textv)==HOLO_JSON_STRING){
            size_t tl=0;const char *tx=holo_json_get_string(textv,&tl);
            unsigned int *occ=(unsigned int*)calloc(nt,sizeof(unsigned int));
            if(!occ){holo_json_free(rj);snprintf(error,error_len,"out of memory occurrence counts");failed=1;break;}
            int any=0,exact=0;double score=0,best_contrib=-1;size_t best_ci=(size_t)-1,best_off=0,best_oend=0;
            for(size_t ti=0;ti<nt;ti++){
                size_t first=(size_t)-1,first_end=0;unsigned int oc=0;
                if(syn_count_profile(profile,tx,tl,(const char*)tv[ti].s,tv[ti].n,&oc,&first,&first_end)!=0){snprintf(error,error_len,"cannot analyze synonym text under requested profile");free(occ);holo_json_free(rj);failed=1;break;}
                occ[ti]=oc;
                if(occ[ti]==0)continue;
                any=1;if(ti==0)exact=1;
                double idf=log(1.0+((double)N-(double)df[ti]+0.5)/((double)df[ti]+0.5));
                double contrib=idf*((double)occ[ti]/((double)occ[ti]+1.2))*tv[ti].weight;
                /* One original term and all its one-layer alternatives form
                 * one synonym group: take the best contribution, never sum
                 * several matched spellings of the same group. */
                if(contrib>score)score=contrib;
                if(best_ci==(size_t)-1||(ti==0&&best_ci!=0)||(best_ci!=0&&(contrib>best_contrib||(contrib==best_contrib&&tv[ti].n>tv[best_ci].n)))){best_ci=ti;best_off=first;best_oend=first_end;best_contrib=contrib;}
            }
            int keep=any&&!failed;
            if(keep){
                if(nres==capres){size_t nc=capres?capres*2:64;STermRes *nr=(STermRes*)realloc(res,nc*sizeof(STermRes));if(!nr){free(occ);holo_json_free(rj);snprintf(error,error_len,"out of memory results");failed=1;break;}res=nr;capres=nc;}
                res[nres].ridx=ridx;res[nres].text=dup_n(tx,tl);res[nres].tlen=tl;res[nres].score=score;res[nres].exact=exact;res[nres].best_ci=best_ci;res[nres].best_off=best_off;res[nres].best_oend=best_oend;res[nres].occ=occ;nres++;
            } else free(occ);
        }
        holo_json_free(rj);ridx++;
    }
    free(rb);holo_query_close(cur);free(sqlz);holo_query_catalog_free(cat);
    if(failed){for(size_t i=0;i<nres;i++){free(res[i].text);free(res[i].occ);}free(res);free(tv);free(df);return -1;}
    qsort(res,nres,sizeof(STermRes),st_res_cmp);
    SBuf out={0};
    sb_add(&out,"{\"contract\":\"holo.synonym.plugin.search.v1\",\"plugin\":{\"capability\":\"text_synonym.v1\",\"op\":");sb_add(&out,detailed?"\"expand_rules\"":"\"expand\"");sb_add(&out,",\"expansions\":");sb_printf(&out,"%u",declared);
    if(detailed&&table_sha256&&strlen(table_sha256)==64){sb_add(&out,"},\"resource\":{\"sha256\":");sb_json(&out,table_sha256,64);sb_add(&out,",\"format\":\"holo.synonym.tsv.v1\"},\"ranking\":\"term_occurrence_idf_v1\",\"rule_attribution\":");sb_add(&out,"true");}
    else {sb_add(&out,"},\"ranking\":\"term_occurrence_idf_v1\",\"rule_attribution\":");sb_add(&out,detailed?"true":"false");}
    sb_add(&out,",\"query\":");sb_json(&out,query,strlen(query));sb_add(&out,",\"domain\":");sb_json(&out,domain,strlen(domain));
    sb_add(&out,",\"mode\":");sb_json(&out,all_terms?"all":"any",all_terms?3:3);
    sb_printf(&out,",\"returned\":%lu,\"total_matches\":%lu,\"results\":[",(unsigned long)(nres<(size_t)top_k?nres:(size_t)top_k),(unsigned long)nres);
    for(size_t i=0;i<nres&&i<(size_t)top_k;i++){
        STermRes *r=&res[i];STerm *best=&tv[r->best_ci];
        if(i)sb_add(&out,",");
        sb_add(&out,"{\"row_index\":");sb_printf(&out,"%llu",(unsigned long long)r->ridx);
        sb_add(&out,",\"text\":");sb_json(&out,r->text,r->tlen);
        sb_printf(&out,",\"score\":%.17g,\"exact_match\":%s,\"matched_term\":",r->score,r->exact?"true":"false");sb_json(&out,(const char*)best->s,best->n);
        sb_printf(&out,",\"matched_snippet_start\":%lu,\"matched_snippet_end\":%lu,\"matched_snippet\":",(unsigned long)r->best_off,(unsigned long)r->best_oend);
        sb_json(&out,r->text+r->best_off,r->best_oend-r->best_off);
        sb_add(&out,",\"groups\":[");
        int firstg=1;
        for(size_t ti=0;ti<nt;ti++){
            if(r->occ[ti]==0)continue;
            size_t off0=(size_t)-1,off1=0;unsigned int oc=0;if(syn_count_profile(profile,r->text,r->tlen,(const char*)tv[ti].s,tv[ti].n,&oc,&off0,&off1)!=0||oc!=r->occ[ti]){snprintf(error,error_len,"profile occurrence evidence mismatch");free(out.p);for(size_t z=0;z<nres;z++){free(res[z].text);free(res[z].occ);}free(res);for(size_t z=0;z<nt;z++){if(tv[z].rule_ids){for(size_t rr=0;rr<tv[z].rule_count;rr++)free(tv[z].rule_ids[rr]);free(tv[z].rule_ids);}}free(tv);free(df);return -1;}
            double idf=log(1.0+((double)N-(double)df[ti]+0.5)/((double)df[ti]+0.5));
            if(!firstg)sb_add(&out,",");firstg=0;
            sb_add(&out,"{\"original\":");sb_json(&out,query,strlen(query));
            sb_add(&out,",\"matched_term\":");sb_json(&out,(const char*)tv[ti].s,tv[ti].n);
            sb_printf(&out,",\"matched_original\":%s,\"reason\":\"%s\",\"occurrences\":%u,\"idf\":%.17g,\"weight\":%.17g,\"original_byte_start\":%lu,\"original_byte_end\":%lu",
                      tv[ti].is_original?"true":"false",tv[ti].is_original?"exact":"plugin_synonym",r->occ[ti],idf,tv[ti].weight,(unsigned long)off0,(unsigned long)off1);
            if(tv[ti].rule_count){
                sb_add(&out,",\"rule_ids\":[");
                for(size_t rr=0;rr<tv[ti].rule_count;rr++){if(rr)sb_add(&out,",");sb_json(&out,tv[ti].rule_ids[rr],strlen(tv[ti].rule_ids[rr]));}
                sb_add(&out,"]");
            }
            sb_add(&out,"}");
        }
        sb_add(&out,"]}");
    }
    sb_add(&out,"]}");*out_json=out.p;
    for(size_t i=0;i<nres;i++){free(res[i].text);free(res[i].occ);}free(res);
    for(size_t ti=0;ti<nt;ti++){if(tv[ti].rule_ids){for(size_t rr=0;rr<tv[ti].rule_count;rr++)free(tv[ti].rule_ids[rr]);free(tv[ti].rule_ids);}}
    free(tv);free(df);return 0;
}
void holo_synonyms_free(char *p){free(p);}
