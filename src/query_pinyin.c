/* SPDX-License-Identifier: Apache-2.0 */
/* T08 local-table pinyin query (sample table; no external runtime/network). */
#include "query_internal.h"
#include "holo/json.h"
#include "holo/sha256.h"
#include "holo/io.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>

typedef struct PRule { char *text, *rule_id; char **base; int *tone; size_t n; size_t tbytes; } PRule;
typedef struct PTable { PRule *r; size_t n, cap; char **inventory; size_t inv_n, inv_cap; char **inv_hash; size_t inv_hash_cap; char digest[72]; } PTable;
typedef struct PBuf { char *p; size_t len, cap; } PBuf;
typedef struct QSyl { char base[32]; int tone; } QSyl;

static int pb_addn(PBuf *b, const char *s, size_t n){ if(b->len+n+1>b->cap){size_t nc=b->cap?b->cap*2:256; while(nc<b->len+n+1)nc*=2; char *np=(char*)realloc(b->p,nc); if(!np)return -1; b->p=np;b->cap=nc;} memcpy(b->p+b->len,s,n); b->len+=n; b->p[b->len]=0; return 0; }
static int pb_add(PBuf *b,const char *s){return pb_addn(b,s,strlen(s));}
static int pb_printf(PBuf *b,const char *fmt,...){char tmp[1024];va_list ap;va_start(ap,fmt);int n=vsnprintf(tmp,sizeof(tmp),fmt,ap);va_end(ap);if(n<0)return -1;if((size_t)n<sizeof(tmp))return pb_addn(b,tmp,(size_t)n);char *big=(char*)malloc((size_t)n+1);if(!big)return -1;va_start(ap,fmt);vsnprintf(big,(size_t)n+1,fmt,ap);va_end(ap);int rc=pb_addn(b,big,(size_t)n);free(big);return rc;}
static int pb_json(PBuf *b,const char *s,size_t n){if(pb_add(b,"\"")!=0)return -1;static const char*hx="0123456789abcdef";for(size_t i=0;i<n;i++){unsigned char c=(unsigned char)s[i];if(c=='"'){if(pb_add(b,"\\\"")!=0)return -1;}else if(c=='\\'){if(pb_add(b,"\\\\")!=0)return -1;}else if(c=='\n'){if(pb_add(b,"\\n")!=0)return -1;}else if(c=='\r'){if(pb_add(b,"\\r")!=0)return -1;}else if(c=='\t'){if(pb_add(b,"\\t")!=0)return -1;}else if(c<0x20){char u[7]={'\\','u','0','0',hx[c>>4],hx[c&15],0};if(pb_addn(b,u,6)!=0)return -1;}else if(pb_addn(b,(char*)&c,1)!=0)return -1;}return pb_add(b,"\"");}
static char *d_n(const char *s,size_t n){char*p=(char*)malloc(n+1);if(!p)return NULL;memcpy(p,s,n);p[n]=0;return p;}
static char *read_all(const char *p,size_t *n){FILE*f=holo_fopen(p,"rb");if(!f)return NULL;fseek(f,0,SEEK_END);long sz=ftell(f);fseek(f,0,SEEK_SET);if(sz<0){fclose(f);return NULL;}char*b=(char*)malloc((size_t)sz+1);if(!b){fclose(f);return NULL;}size_t g=fread(b,1,(size_t)sz,f);fclose(f);b[g]=0;*n=g;return b;}

static unsigned long inv_hfn(const char *s,size_t n){unsigned long h=1469598103934665603UL;for(size_t i=0;i<n;i++){h^=(unsigned char)s[i];h*=1099511628211UL;}return h;}
static int inv_has(PTable *t,const char *s,size_t n){if(!t->inv_hash||!t->inv_hash_cap)return 0;size_t mask=t->inv_hash_cap-1,i=inv_hfn(s,n)&mask;while(t->inv_hash[i]){if(strlen(t->inv_hash[i])==n&&memcmp(t->inv_hash[i],s,n)==0)return 1;i=(i+1)&mask;}return 0;}
static int inv_rehash(PTable *t,size_t nc){char**nh=(char**)calloc(nc,sizeof(char*));if(!nh)return -1;size_t mask=nc-1;for(size_t k=0;k<t->inv_n;k++){const char*x=t->inventory[k];size_t n=strlen(x),i=inv_hfn(x,n)&mask;while(nh[i])i=(i+1)&mask;nh[i]=(char*)x;}free(t->inv_hash);t->inv_hash=nh;t->inv_hash_cap=nc;return 0;}
static void inv_add(PTable *t,const char *s,size_t n){if(inv_has(t,s,n))return;if(t->inv_n==t->inv_cap){size_t nc=t->inv_cap?t->inv_cap*2:64;char**ni=(char**)realloc(t->inventory,nc*sizeof(char*));if(!ni)return;t->inventory=ni;t->inv_cap=nc;}char*dp=d_n(s,n);if(!dp)return;t->inventory[t->inv_n++]=dp;if(!t->inv_hash||(t->inv_n*2)>t->inv_hash_cap){size_t nc=t->inv_hash_cap?t->inv_hash_cap*2:128;while(nc<t->inv_n*4)nc*=2;if(inv_rehash(t,nc)!=0)return;}else{size_t mask=t->inv_hash_cap-1,i=inv_hfn(dp,n)&mask;while(t->inv_hash[i])i=(i+1)&mask;t->inv_hash[i]=dp;}}
static int tone_from_digit(char c){return c>='1'&&c<='5'?c-'0':0;}
static void norm_syllable(const char *in,size_t n,char *base,size_t bcap,int *tone){size_t k=0;int tn=0;for(size_t i=0;i<n;i++){unsigned char c=(unsigned char)in[i];if(c>='0'&&c<='5'){tn=c-'0';continue;}if(c>='A'&&c<='Z')c=(unsigned char)tolower(c);if((c>='a'&&c<='z')||c=='v'){if(k+1<bcap)base[k++]=(char)c;}}base[k]=0;*tone=tn;}
static int load_table(const char *path,PTable *t,char *err,size_t errlen){size_t len=0;char*bytes=read_all(path,&len);if(!bytes){snprintf(err,errlen,"pinyin resource unavailable: %s",path);return -1;}char hex[65];holo_sha256_hex(bytes,len,hex);snprintf(t->digest,sizeof(t->digest),"sha256:%s",hex);size_t pos=0;
    while(pos<len){size_t ls=pos;while(pos<len&&bytes[pos]!='\n')pos++;size_t le=pos;if(pos<len)pos++;if(le>ls&&bytes[le-1]=='\r')le--;if(le==ls||bytes[ls]=='#')continue;
        size_t f1s=ls,f1e=0,f2e=0;size_t p=ls;while(p<le&&bytes[p]!='\t')p++;f1e=p;if(p>=le)goto bad; p++;size_t f2s=p;while(p<le&&bytes[p]!='\t')p++;f2e=p;if(p>=le)goto bad; p++;size_t f3s=p;while(p<le&&bytes[p]!='\t')p++;size_t f3e=p;
        if(f1e==f1s||f2e==f2s)goto bad; if(t->n==t->cap){size_t nc=t->cap?t->cap*2:32;PRule*nr=(PRule*)realloc(t->r,nc*sizeof(PRule));if(!nr)goto bad;t->r=nr;t->cap=nc;}PRule*r=&t->r[t->n++];memset(r,0,sizeof(*r));
        r->text=d_n(bytes+f1s,f1e-f1s);r->rule_id=d_n(bytes+f3s,f3e-f3s);
        char tmp[256];size_t n2=f2e-f2s;if(n2>=sizeof(tmp))goto bad;memcpy(tmp,bytes+f2s,n2);tmp[n2]=0;
        size_t cap_n=0;int in_tok=0;for(size_t k=0;k<n2;k++){if(tmp[k]==' '){in_tok=0;}else if(!in_tok){in_tok=1;cap_n++;}}if(cap_n==0||cap_n>64)goto bad;
        r->base=(char**)calloc(cap_n,sizeof(char*));r->tone=(int*)calloc(cap_n,sizeof(int));if(!r->base||!r->tone)goto bad;char*save=tmp;while(*save){while(*save==' ')save++;if(!*save)break;char*e=save;while(*e&&*e!=' ')e++;char base[32];int tone=0;norm_syllable(save,(size_t)(e-save),base,sizeof(base),&tone);if(!base[0])goto bad;if(r->n>=cap_n)goto bad;r->base[r->n]=d_n(base,strlen(base));r->tone[r->n]=tone;r->n++;inv_add(t,base,strlen(base));save=e;}
        if(r->n==0)goto bad;r->tbytes=strlen(r->text);
    }
    free(bytes); if(t->n==0){snprintf(err,errlen,"pinyin table has no rules");return -1;} return 0;
bad: free(bytes);snprintf(err,errlen,"invalid pinyin table line");return -1;}
static void free_table(PTable *t){for(size_t i=0;i<t->n;i++){free(t->r[i].text);free(t->r[i].rule_id);for(size_t k=0;k<t->r[i].n;k++)free(t->r[i].base[k]);free(t->r[i].base);free(t->r[i].tone);}free(t->r);for(size_t i=0;i<t->inv_n;i++)free(t->inventory[i]);free(t->inventory);free(t->inv_hash);}

static int py_decode_utf8(const unsigned char *s,size_t n,size_t at,unsigned int *cp,size_t *used){
    unsigned char c=s[at];*used=0;
    if(c<0x80){*cp=c;*used=1;return 0;}
    size_t len=0;unsigned int v=0;
    if((c&0xE0)==0xC0){len=2;v=c&0x1F;}else if((c&0xF0)==0xE0){len=3;v=c&0x0F;}else if((c&0xF8)==0xF0){len=4;v=c&0x07;}else return -1;
    if(at+len>n)return -1;
    for(size_t k=1;k<len;k++){if((s[at+k]&0xC0)!=0x80)return -1;v=(v<<6)|(s[at+k]&0x3F);}
    *cp=v;*used=len;return 0;
}
static int py_precomposed(unsigned int cp,char *base,int *tone){
    *tone=0;
    switch(cp){
        case 0x0101:case 0x0100:*base='a';*tone=1;return 1;
        case 0x00E1:case 0x00C1:*base='a';*tone=2;return 1;
        case 0x01CE:case 0x01CD:*base='a';*tone=3;return 1;
        case 0x00E0:case 0x00C0:*base='a';*tone=4;return 1;
        case 0x0113:case 0x0112:*base='e';*tone=1;return 1;
        case 0x00E9:case 0x00C9:*base='e';*tone=2;return 1;
        case 0x011B:case 0x011A:*base='e';*tone=3;return 1;
        case 0x00E8:case 0x00C8:*base='e';*tone=4;return 1;
        case 0x012B:case 0x012A:*base='i';*tone=1;return 1;
        case 0x00ED:case 0x00CD:*base='i';*tone=2;return 1;
        case 0x01D0:case 0x01CF:*base='i';*tone=3;return 1;
        case 0x00EC:case 0x00CC:*base='i';*tone=4;return 1;
        case 0x014D:case 0x014C:*base='o';*tone=1;return 1;
        case 0x00F3:case 0x00D3:*base='o';*tone=2;return 1;
        case 0x01D2:case 0x01D1:*base='o';*tone=3;return 1;
        case 0x00F2:case 0x00D2:*base='o';*tone=4;return 1;
        case 0x016B:case 0x016A:*base='u';*tone=1;return 1;
        case 0x00FA:case 0x00DA:*base='u';*tone=2;return 1;
        case 0x01D4:case 0x01D3:*base='u';*tone=3;return 1;
        case 0x00F9:case 0x00D9:*base='u';*tone=4;return 1;
        case 0x00FC:case 0x00DC:*base='v';return 1;
        case 0x01D6:case 0x01D5:*base='v';*tone=1;return 1;
        case 0x01D8:case 0x01D7:*base='v';*tone=2;return 1;
        case 0x01DA:case 0x01D9:*base='v';*tone=3;return 1;
        case 0x01DC:case 0x01DB:*base='v';*tone=4;return 1;
        default:return 0;
    }
}
static int parse_query(PTable *t,const char *query,QSyl **out,size_t *count,char *err,size_t errlen){
    size_t qn=strlen(query);char work[1024];size_t wl=0;int pending=0;int in_syl=0;int need_sep=0;
    #define PY_PUT(ch) do{if(wl>=sizeof(work)-2){snprintf(err,errlen,"pinyin query is too long");return -1;}work[wl++]=(char)(ch);}while(0)
    for(size_t i=0;i<qn;){
        unsigned char c=(unsigned char)query[i];unsigned int cp=0;size_t used=0;
        if(c<0x80){
            used=1;
            if(c==' '||c=='\t'||c=='\''||c==','||c=='-'){
                if(pending){PY_PUT('0'+pending);pending=0;in_syl=0;}
                if(wl==0||work[wl-1]!=' ')PY_PUT(' ');
                need_sep=0;i++;continue;
            }
            if(c>='0'&&c<='9'){
                if(c<'1'||c>'5'){snprintf(err,errlen,"invalid pinyin tone digit");return -1;}
                if(!in_syl){snprintf(err,errlen,"repeated or unattached pinyin tone digit");return -1;}
                int tn=c-'0';
                if(pending&&pending!=tn){snprintf(err,errlen,"conflicting pinyin tone mark and digit");return -1;}
                PY_PUT(c);pending=0;in_syl=0;need_sep=1;i++;continue;
            }
            if(c>='A'&&c<='Z')c=(unsigned char)(c+32);
            if(c>='a'&&c<='z'){
                if(need_sep){PY_PUT(' ');need_sep=0;}
                PY_PUT(c);in_syl=1;i++;continue;
            }
            snprintf(err,errlen,"invalid character in pinyin query (byte %u)",(unsigned)c);return -1;
        }
        if(py_decode_utf8((const unsigned char*)query,qn,i,&cp,&used)!=0){snprintf(err,errlen,"invalid UTF-8 in pinyin query");return -1;}
        char base=0;int tn=0;
        if(py_precomposed(cp,&base,&tn)){
            if(tn){if(pending){snprintf(err,errlen,"multiple pinyin tone marks in one syllable");return -1;}pending=tn;}
            if(need_sep){PY_PUT(' ');need_sep=0;}
            PY_PUT(base);in_syl=1;i+=used;continue;
        }
        if(cp==0x0308){
            /* combining diaeresis: u -> v */
            if(!in_syl||wl==0||work[wl-1]!='u'){snprintf(err,errlen,"combining diaeresis must follow u");return -1;}
            work[wl-1]='v';i+=used;continue;
        }
        int ct=0;if(cp==0x0304)ct=1;else if(cp==0x0301)ct=2;else if(cp==0x030C)ct=3;else if(cp==0x0300)ct=4;
        if(ct){
            if(!in_syl){snprintf(err,errlen,"combining pinyin tone mark without a base syllable");return -1;}
            if(pending){snprintf(err,errlen,"multiple pinyin tone marks in one syllable");return -1;}
            pending=ct;i+=used;continue;
        }
        snprintf(err,errlen,"invalid or unsupported character in pinyin query");return -1;
    }
    if(pending){PY_PUT('0'+pending);pending=0;}
    work[wl]=0;
    #undef PY_PUT
    QSyl *s=(QSyl*)calloc(32,sizeof(QSyl));size_t cap=32,n=0;size_t p=0;
    while(p<wl){while(p<wl&&work[p]==' ')p++;size_t cs=p;while(p<wl&&work[p]!=' ')p++;size_t ce=p;if(cs==ce)continue;
        size_t ci=cs;while(ci<ce){size_t best=0;
            for(size_t k=0;k<t->inv_n;k++){size_t bl=strlen(t->inventory[k]);if(bl<=best||ci+bl>ce)continue;int eq=1;for(size_t z=0;z<bl;z++){char c=tolower((unsigned char)work[ci+z]);if(c!=t->inventory[k][z]){eq=0;break;}}if(eq)best=bl;}
            if(best==0){snprintf(err,errlen,"unrecognized pinyin syllable near '%.*s'",(int)(ce-ci),work+ci);free(s);return -1;}
            if(n==cap){cap*=2;s=(QSyl*)realloc(s,cap*sizeof(QSyl));if(!s)return -1;}
            char raw[64];size_t rl=best<sizeof(raw)?best:sizeof(raw)-1;memcpy(raw,work+ci,rl);raw[rl]=0;int tn=0;norm_syllable(raw,rl,s[n].base,sizeof(s[n].base),&tn);
            size_t adv=best;if(ci+adv<ce&&work[ci+adv]>='1'&&work[ci+adv]<='5'){tn=work[ci+adv]-'0';adv++;}
            if(!s[n].base[0]){snprintf(err,errlen,"invalid pinyin syllable");free(s);return -1;}s[n].tone=tn;n++;ci+=adv;
        }
    }
    if(n==0){free(s);snprintf(err,errlen,"empty pinyin query");return -1;}
    *out=s;*count=n;return 0;
}
/* Note: norm_syllable above handles UTF-8 tone-marked vowels via Latin-1 supplement mapping. */

static int py_rule_char_range(const PRule *r,size_t first,size_t count,size_t *start,size_t *end){
    if(!r||first+count>r->n||count==0)return 0;
    size_t tl=strlen(r->text),toff=0,cidx=0;
    while(toff<tl&&cidx<first){unsigned char c=(unsigned char)r->text[toff];size_t adv=c>=0xF0?4:c>=0xE0?3:c>=0xC0?2:1;if(toff+adv>tl)return 0;toff+=adv;cidx++;}
    if(cidx!=first)return 0;
    *start=toff;
    for(size_t k=0;k<count;k++){if(toff>=tl)return 0;unsigned char c=(unsigned char)r->text[toff];size_t adv=c>=0xF0?4:c>=0xE0?3:c>=0xC0?2:1;if(toff+adv>tl)return 0;toff+=adv;}
    *end=toff;return 1;
}
static int py_plugin_valid(const unsigned char *terms,size_t len){
    if(!terms||len<4)return 0;uint32_t count=0;memcpy(&count,terms,4);if(count>4096)return 0;size_t off=4;
    for(uint32_t i=0;i<count;i++){if(off+4>len)return 0;uint32_t n=0;memcpy(&n,terms+off,4);off+=4;if(n==0||off+n>len)return 0;off+=n;}
    return off==len;
}
static int py_plugin_has(const unsigned char *terms,size_t len,const char *snip,size_t sn){
    if(!terms||len<4)return 0;uint32_t count=0;memcpy(&count,terms,4);size_t off=4;
    for(uint32_t i=0;i<count;i++){uint32_t n=0;memcpy(&n,terms+off,4);off+=4;if((size_t)n==sn&&memcmp(terms+off,snip,sn)==0)return 1;off+=n;}
    return 0;
}
static int pinyin_search_impl(const char *bundle_path,const char *table,const char *column,const char *query,const char *table_path,const char *input_mode,const char *tone_mode,int top_k,int plugin_mode,const unsigned char *plugin_terms,size_t plugin_terms_len,char **out_json,char *error,size_t error_len){
    if(error&&error_len)error[0]=0;if(out_json)*out_json=NULL;if(!bundle_path||!table||!column||!query||!table_path||!out_json){snprintf(error,error_len,"invalid pinyin search arguments");return -1;}if(top_k<=0)top_k=10;
    int latin=input_mode&&strcmp(input_mode,"latin")==0;int ignore_tone=tone_mode&&strcmp(tone_mode,"ignore")==0;if(!latin&&tone_mode&&strcmp(tone_mode,"strict")!=0&&strcmp(tone_mode,"ignore")!=0){snprintf(error,error_len,"tone mode must be strict|ignore");return -1;}if(input_mode&&strcmp(input_mode,"pinyin")!=0&&strcmp(input_mode,"latin")!=0){snprintf(error,error_len,"input mode must be pinyin|latin");return -1;}
    PTable tab;memset(&tab,0,sizeof(tab));if(load_table(table_path,&tab,error,error_len)!=0)return -1;QSyl*qs=NULL;size_t qn=0;if(!latin){if(parse_query(&tab,query,&qs,&qn,error,error_len)!=0){free_table(&tab);return -1;}if(!ignore_tone){for(size_t i=0;i<qn;i++)if(qs[i].tone==0){free(qs);free_table(&tab);snprintf(error,error_len,"strict tone mode requires a tone on every query syllable; use --tone ignore or add tone digits/marks");return -1;}}}
    /* scan rows */
    HoloQueryCatalog *cat=holo_query_catalog_new();char berr[512];if(!cat||holo_query_catalog_add_bundle(cat,NULL,bundle_path,berr,sizeof(berr))!=0){free(qs);free_table(&tab);snprintf(error,error_len,"cannot open bundle: %s",berr);if(cat)holo_query_catalog_free(cat);return -1;}
    PBuf sql={0};pb_add(&sql,"SELECT \"");pb_add(&sql,column);pb_add(&sql,"\" FROM \"");pb_add(&sql,table);pb_add(&sql,"\"");char*sqlz=d_n(sql.p,sql.len);free(sql.p);HoloQueryCursor*cur=holo_query_open(cat,sqlz,berr,sizeof(berr));free(sqlz);if(!cur){holo_query_catalog_free(cat);free(qs);free_table(&tab);snprintf(error,error_len,"cannot open table/column: %s",berr);return -1;}
    PBuf out={0};
    if(plugin_mode){
        if(!py_plugin_valid(plugin_terms,plugin_terms_len)){pb_add(&out,"");free_table(&tab);holo_query_close(cur);holo_query_catalog_free(cat);free(qs);snprintf(error,error_len,"malformed or missing pinyin plugin lookup response");return -1;}
        pb_add(&out,"{\"contract\":\"holo.pinyin.plugin.search.v1\",\"plugin\":{\"capability\":\"text_pinyin.v1\",\"op\":\"lookup\",\"context\":\"longest_phrase_partial_syllable_v1\"},\"candidate_source\":\"checked_plugin_lookup_response\",\"ranking\":\"phrase_syllable_evidence_v1\",");
    }
    else pb_add(&out,"{\"contract\":\"holo.pinyin.search.v1\",");
    pb_add(&out,"\"resource\":{\"path\":");pb_json(&out,table_path,strlen(table_path));pb_printf(&out,",\"sha256\":\"%s\",\"rules\":%lu},\"config\":{\"input\":\"%s\",\"tone_mode\":\"%s\"},\"query\":",tab.digest,(unsigned long)tab.n,latin?"latin":"pinyin",ignore_tone?"ignore":"strict");pb_json(&out,query,strlen(query));pb_add(&out,",\"normalized_syllables\":[");for(size_t i=0;i<qn;i++){if(i)pb_add(&out,",");pb_printf(&out,"\"%s%d\"",qs[i].base,qs[i].tone);}pb_add(&out,"],\"results\":[");
    char*rb=(char*)malloc(4*1024*1024);size_t nres=0,printed=0;uint64_t ridx=0;
    for(;;){int st=holo_query_next(cur,rb,4*1024*1024,berr,sizeof(berr));if(st<0){snprintf(error,error_len,"scan failed: %s",berr);break;}if(st==0)break;HoloJson*rj=holo_json_parse(rb,strlen(rb),berr,sizeof(berr));if(!rj)break;const HoloJsonValue*ro=holo_json_root(rj);const HoloJsonValue*tv=holo_json_get(ro,column);
        if(tv&&holo_json_type(tv)==HOLO_JSON_STRING){size_t tl=0;const char*txt=holo_json_get_string(tv,&tl);
            if(latin){const char*h=strstr(txt,query);if(h){nres++;if(printed<(size_t)top_k){if(printed)pb_add(&out,",");pb_printf(&out,"{\"row_index\":%llu,\"text\":",(unsigned long long)ridx);pb_json(&out,txt,tl);size_t bs=(size_t)(h-txt);pb_printf(&out,",\"matched_snippet\":\"%s\",\"original_byte_start\":%lu,\"original_byte_end\":%lu,\"syllable_start\":0,\"syllable_end\":0,\"tone_mode\":\"n/a\",\"reason\":\"literal_exact\",\"matched_pronunciation\":null}",query,(unsigned long)bs,(unsigned long)(bs+strlen(query)));printed++;}}}
            else { /* Longest phrase segmentation with contextual syllable lookup. */
                size_t pos=0,seg_index=0;int matched=0;size_t ms=0,me=0;PBuf pron={0};PBuf syls={0};char rule_matched[128]={0};size_t mss=0,mse=0;
                while(pos<tl){
                    const PRule *longest=NULL,*matching=NULL;size_t longest_len=0,match_start=0;
                    for(size_t i=0;i<tab.n;i++){
                        const PRule *r=&tab.r[i];size_t bl=strlen(r->text);
                        if(pos+bl>tl||memcmp(txt+pos,r->text,bl)!=0)continue;
                        if(bl>longest_len){longest_len=bl;longest=r;matching=NULL;match_start=0;}
                        if(bl!=longest_len)continue;
                        if(!longest)longest=r;
                        if(qn>r->n)continue;
                        int found=0;size_t found_at=0;
                        for(size_t s=0;s+qn<=r->n&&!found;s++){
                            int ok=1;
                            for(size_t q=0;q<qn;q++){
                                if(strcmp(r->base[s+q],qs[q].base)!=0||(!ignore_tone&&r->tone[s+q]!=qs[q].tone)){ok=0;break;}
                            }
                            if(ok){found=1;found_at=s;}
                        }
                        if(found&&!matching){matching=r;match_start=found_at;}
                    }
                    const PRule *best=matching?matching:longest;
                    size_t adv=1;
                    if(longest)adv=longest_len;
                    else {unsigned char c=(unsigned char)txt[pos];if(c>=0xF0)adv=4;else if(c>=0xE0)adv=3;else if(c>=0xC0)adv=2;if(pos+adv>tl)adv=1;}
                    if(matching&&!matched){
                        const PRule *b=matching;size_t bs=0,be=0;
                        size_t rel_s=pos,rel_e=pos+adv;
                        if(py_rule_char_range(b,match_start,qn,&bs,&be)&&pos+be<=tl){rel_s=pos+bs;rel_e=pos+be;}
                        if(!plugin_mode||py_plugin_has(plugin_terms,plugin_terms_len,txt+rel_s,rel_e-rel_s)){
                            matched=1;ms=rel_s;me=rel_e;mss=seg_index+match_start;mse=seg_index+match_start+qn-1;
                            snprintf(rule_matched,sizeof(rule_matched),"%s",b->rule_id);
                            for(size_t q=0;q<qn;q++){size_t i=match_start+q;if(q)pb_add(&pron," ");pb_printf(&pron,"%s%d",b->base[i],b->tone[i]);if(q)pb_add(&syls,",");pb_printf(&syls,"\"%s%d\"",b->base[i],b->tone[i]);}
                        }
                    }
                    seg_index += best?best->n:1;pos+=adv;
                }
                if(matched){nres++;
                  if(printed<(size_t)top_k){if(printed)pb_add(&out,",");pb_printf(&out,"{\"row_index\":%llu,\"text\":",(unsigned long long)ridx);pb_json(&out,txt,tl);pb_add(&out,",\"matched_snippet\":");pb_json(&out,txt+ms,me-ms);
                    pb_printf(&out,",\"original_byte_start\":%lu,\"original_byte_end\":%lu,\"syllable_start\":%lu,\"syllable_end\":%lu,\"tone_mode\":\"%s\",\"reason\":\"pinyin_context_exact\",\"rule_id\":\"%s\",\"matched_pronunciation\":",(unsigned long)ms,(unsigned long)me,(unsigned long)mss,(unsigned long)mse,ignore_tone?"ignore":"strict",rule_matched);
                    pb_json(&out,pron.p?pron.p:"",pron.len);pb_add(&out,",\"matched_syllables\":[");pb_add(&out,syls.p?syls.p:"");pb_add(&out,"]}");printed++;
                  }free(pron.p);free(syls.p);}
            }
        }
        holo_json_free(rj);ridx++;
    }
    free(rb);holo_query_close(cur);pb_printf(&out,"],\"returned\":%lu,\"total_matches\":%lu}",(unsigned long)printed,(unsigned long)nres);*out_json=out.p;
    holo_query_catalog_free(cat);free(qs);free_table(&tab);return 0;
}
int holo_pinyin_search_json(const char *bundle_path,const char *table,const char *column,const char *query,const char *table_path,const char *input_mode,const char *tone_mode,int top_k,char **out_json,char *error,size_t error_len){
    return pinyin_search_impl(bundle_path,table,column,query,table_path,input_mode,tone_mode,top_k,0,NULL,0,out_json,error,error_len);
}
int holo_pinyin_plugin_search_json(const char *bundle_path,const char *table,const char *column,const char *query,const char *table_path,const char *input_mode,const char *tone_mode,const unsigned char *plugin_terms,size_t plugin_terms_len,int top_k,char **out_json,char *error,size_t error_len){
    return pinyin_search_impl(bundle_path,table,column,query,table_path,input_mode,tone_mode,top_k,1,plugin_terms,plugin_terms_len,out_json,error,error_len);
}

/* Formal product path backed by the runtime ABI 4 pinyin operator.  The host
 * owns bundle access and ranking/evidence; the plugin owns pronunciation
 * normalization and expansion.  Candidates are the framed `lookup` response
 * [u32 count][u32 len + UTF-8 text ...]. */
typedef struct PTerm { const unsigned char *s; size_t n; } PTerm;
typedef struct PTermRes { uint64_t ridx; char *text; size_t tlen; size_t best_ci; size_t best_off; long long total_occ; } PTermRes;
static int pterm_res_cmp(const void *pa,const void *pb){
    const PTermRes *a=(const PTermRes*)pa,*b=(const PTermRes*)pb;
    if(a->total_occ!=b->total_occ)return a->total_occ>b->total_occ?-1:1;
    if(a->ridx!=b->ridx)return a->ridx<b->ridx?-1:1;
    return 0;
}
int holo_pinyin_terms_search_json(const char *bundle_path,const char *table,const char *column,const char *query,const unsigned char *terms,size_t terms_len,int top_k,char **out_json,char *error,size_t error_len){
    if(error&&error_len)error[0]=0;if(out_json)*out_json=NULL;
    if(!bundle_path||!table||!column||!query||!terms||terms_len<4||!out_json){snprintf(error,error_len,"invalid pinyin plugin search arguments");return -1;}
    if(top_k<=0)top_k=10;
    uint32_t declared=0;memcpy(&declared,terms,4);
    if(declared>1024){snprintf(error,error_len,"pinyin plugin candidate count exceeds limit");return -1;}
    PTerm *tv=(PTerm*)calloc(declared?declared:1,sizeof(PTerm));if(!tv){snprintf(error,error_len,"out of memory parsing pinyin plugin response");return -1;}
    size_t off=4;
    for(uint32_t i=0;i<declared;i++){
        if(off+4>terms_len){snprintf(error,error_len,"malformed pinyin plugin response frame");goto bad_terms;}
        uint32_t n=0;memcpy(&n,terms+off,4);off+=4;
        if(n==0||off+n>terms_len){snprintf(error,error_len,"malformed pinyin plugin response item");goto bad_terms;}
        tv[i].s=terms+off;tv[i].n=n;off+=n;
    }
    if(off!=terms_len){snprintf(error,error_len,"trailing bytes in pinyin plugin response");goto bad_terms;}
    HoloQueryCatalog *cat=holo_query_catalog_new();char berr[512];
    if(!cat||holo_query_catalog_add_bundle(cat,NULL,bundle_path,berr,sizeof(berr))!=0){snprintf(error,error_len,"cannot open bundle: %s",berr);if(cat)holo_query_catalog_free(cat);goto bad_terms;}
    PBuf sql={0};pb_add(&sql,"SELECT \"");pb_add(&sql,column);pb_add(&sql,"\" FROM \"");pb_add(&sql,table);pb_add(&sql,"\"");
    char *sqlz=d_n(sql.p,sql.len);free(sql.p);HoloQueryCursor *cur=holo_query_open(cat,sqlz,berr,sizeof(berr));free(sqlz);
    if(!cur){snprintf(error,error_len,"cannot open table/column: %s",berr);holo_query_catalog_free(cat);goto bad_terms;}
    PTermRes *res=NULL;size_t nres=0,capres=0;
    char *rb=(char*)malloc(4*1024*1024);
    if(!rb){snprintf(error,error_len,"out of memory row buffer");holo_query_close(cur);holo_query_catalog_free(cat);goto bad_terms;}
    uint64_t ridx=0;int failed=0;
    for(;;){
        int st=holo_query_next(cur,rb,4*1024*1024,berr,sizeof(berr));
        if(st<0){snprintf(error,error_len,"scan failed: %s",berr);failed=1;break;}
        if(st==0)break;
        HoloJson *rj=holo_json_parse(rb,strlen(rb),berr,sizeof(berr));
        if(!rj){snprintf(error,error_len,"invalid row JSON");failed=1;break;}
        const HoloJsonValue *ro=holo_json_root(rj);const HoloJsonValue *textv=holo_json_get(ro,column);
        if(textv&&holo_json_type(textv)==HOLO_JSON_STRING){
            size_t tl=0;const char *tx=holo_json_get_string(textv,&tl);
            long long total=0;size_t best_ci=(size_t)-1,best_off=0;uint32_t best_occ=0;size_t best_len=0;
            for(uint32_t ci=0;ci<declared;ci++){
                const unsigned char *needle=tv[ci].s;size_t nl=tv[ci].n;
                if(nl>tl)continue;
                uint32_t occ=0;size_t first=(size_t)-1;
                for(size_t p=0;p+nl<=tl;p++){
                    if(memcmp((const unsigned char*)tx+p,needle,nl)==0){if(first==(size_t)-1)first=p;occ++;}
                }
                if(occ>0){
                    total+=occ;
                    if(best_ci==(size_t)-1||occ>best_occ||(occ==best_occ&&nl>best_len)){
                        best_ci=ci;best_off=first;best_occ=occ;best_len=nl;
                    }
                }
            }
            if(total>0){
                if(nres==capres){size_t nc=capres?capres*2:64;PTermRes *nr=(PTermRes*)realloc(res,nc*sizeof(PTermRes));if(!nr){holo_json_free(rj);snprintf(error,error_len,"out of memory results");failed=1;break;}res=nr;capres=nc;}
                res[nres].ridx=ridx;res[nres].text=d_n(tx,tl);res[nres].tlen=tl;res[nres].best_ci=best_ci;res[nres].best_off=best_off;res[nres].total_occ=total;nres++;
            }
        }
        holo_json_free(rj);ridx++;
    }
    free(rb);holo_query_close(cur);holo_query_catalog_free(cat);
    if(failed){for(size_t i=0;i<nres;i++)free(res[i].text);free(res);goto bad_terms;}
    qsort(res,nres,sizeof(PTermRes),pterm_res_cmp);
    PBuf out={0};pb_add(&out,"{\"contract\":\"holo.pinyin.plugin.search.v1\",\"plugin\":{\"capability\":\"text_pinyin.v1\",\"op\":\"lookup\",\"candidates\":");pb_printf(&out,"%u",declared);
    pb_add(&out,"},\"ranking\":\"candidate_occurrence_count_v1\",\"query\":");pb_json(&out,query,strlen(query));
    pb_printf(&out,",\"returned\":%lu,\"total_matches\":%lu,\"results\":[",(unsigned long)(nres<(size_t)top_k?nres:(size_t)top_k),(unsigned long)nres);
    for(size_t i=0;i<nres&&i<(size_t)top_k;i++){
        if(i)pb_add(&out,",");
        pb_printf(&out,"{\"row_index\":%llu,\"score\":%lld,\"occurrences\":%lld,",(unsigned long long)res[i].ridx,res[i].total_occ,res[i].total_occ);
        pb_add(&out,"\"matched_candidate\":");pb_json(&out,(const char*)tv[res[i].best_ci].s,tv[res[i].best_ci].n);
        pb_printf(&out,",\"original_byte_start\":%lu,\"original_byte_end\":%lu,\"unit\":\"utf8_bytes\",\"reason\":\"plugin_pronunciation_candidate\",\"text\":",(unsigned long)res[i].best_off,(unsigned long)(res[i].best_off+tv[res[i].best_ci].n));
        pb_json(&out,res[i].text,res[i].tlen);pb_add(&out,",\"matched_snippet\":");pb_json(&out,res[i].text+res[i].best_off,tv[res[i].best_ci].n);pb_add(&out,"}");
    }
    pb_add(&out,"]}");*out_json=out.p;
    for(size_t i=0;i<nres;i++)free(res[i].text);free(res);free(tv);return 0;
bad_terms:
    free(tv);return -1;
}
void holo_pinyin_free(char *p){free(p);}
