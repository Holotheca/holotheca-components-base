/* SPDX-License-Identifier: Apache-2.0 */
/* T09 manual-vector semantic / lexical / RRF-hybrid prototype.  Lexical
 * ranks are supplied by the fixture; no real embedding model or tokenizer is
 * bundled.  All vector data is local JSON. */
#include "query_internal.h"
#include "holo/json.h"
#include "holo/io.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdarg.h>

typedef struct Seg { long long row_key; int seg_index; long long bs,be,obs,obe; char *text; size_t tlen; double *vec; int dim; int lex_rank; double cosine; size_t idx; } Seg;
typedef struct B { char*p; size_t len,cap; } B;
static int ba(B*b,const char*s,size_t n){if(b->len+n+1>b->cap){size_t nc=b->cap?b->cap*2:256;while(nc<b->len+n+1)nc*=2;char*np=(char*)realloc(b->p,nc);if(!np)return -1;b->p=np;b->cap=nc;}memcpy(b->p+b->len,s,n);b->len+=n;b->p[b->len]=0;return 0;}
static int bs(B*b,const char*s){return ba(b,s,strlen(s));}
static int bf(B*b,const char*fmt,...){char t[512];va_list ap;va_start(ap,fmt);int n=vsnprintf(t,sizeof(t),fmt,ap);va_end(ap);return n<0?-1:ba(b,t,(size_t)n);}
static int bj(B*b,const char*s,size_t n){if(bs(b,"\"")!=0)return -1;static const char*hx="0123456789abcdef";for(size_t i=0;i<n;i++){unsigned char c=(unsigned char)s[i];if(c=='"'){if(bs(b,"\\\"")!=0)return -1;}else if(c=='\\'){if(bs(b,"\\\\")!=0)return -1;}else if(c=='\n'){if(bs(b,"\\n")!=0)return -1;}else if(c=='\r'){if(bs(b,"\\r")!=0)return -1;}else if(c=='\t'){if(bs(b,"\\t")!=0)return -1;}else if(c<0x20){char u[7]={'\\','u','0','0',hx[c>>4],hx[c&15],0};if(ba(b,u,6)!=0)return -1;}else if(ba(b,(char*)&c,1)!=0)return -1;}return bs(b,"\"");}
static char *dn(const char*s,size_t n){char*p=(char*)malloc(n+1);if(!p)return NULL;memcpy(p,s,n);p[n]=0;return p;}
static char *readall(const char*p,size_t*n){FILE*f=holo_fopen(p,"rb");if(!f)return NULL;fseek(f,0,SEEK_END);long z=ftell(f);fseek(f,0,SEEK_SET);if(z<0){fclose(f);return NULL;}char*b=(char*)malloc((size_t)z+1);if(!b){fclose(f);return NULL;}size_t g=fread(b,1,(size_t)z,f);fclose(f);b[g]=0;*n=g;return b;}

static int sem_utf8_boundary(const char *s, size_t len, size_t pos) {
    if (pos > len) return 0;
    size_t i = 0;
    while (i < len && i < pos) {
        unsigned char c = (unsigned char)s[i];
        size_t k = c < 0x80 ? 1 : (c & 0xe0) == 0xc0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : (c & 0xf8) == 0xf0 ? 4 : 0;
        if (k == 0 || i + k > len) return 0;
        for (size_t j = 1; j < k; j++) if (((unsigned char)s[i+j] & 0xc0) != 0x80) return 0;
        if (i + k == pos) return 1;
        i += k;
    }
    return i == pos;
}
static int cmp_sem(const void*pa,const void*pb){const Seg*a=*(const Seg*const*)pa,*b=*(const Seg*const*)pb;if(a->cosine!=b->cosine)return a->cosine>b->cosine?-1:1;if(a->row_key!=b->row_key)return a->row_key<b->row_key?-1:1;if(a->seg_index!=b->seg_index)return a->seg_index<b->seg_index?-1:1;return 0;}

typedef double (*HoloSemanticCosineFn)(const double *a,const double *b,int dim,void *ctx);
static int semantic_search_impl(const char *index_path,const char *query_vec,const char *channel,int top_k,int offset,int k_const,int allow_lexical_fallback,HoloSemanticCosineFn cosine_fn,void *cosine_ctx,int plugin_mode,char **out_json,char *error,size_t error_len){
    if(error&&error_len)error[0]=0;if(out_json)*out_json=NULL;if(!index_path||!query_vec||!out_json){snprintf(error,error_len,"invalid semantic search arguments");return -1;}
    int sem=0,lex=0,hyb=0;if(!channel||strcmp(channel,"semantic")==0)sem=1;else if(strcmp(channel,"lexical")==0)lex=1;else if(strcmp(channel,"hybrid")==0)hyb=1;else{snprintf(error,error_len,"channel must be semantic|lexical|hybrid");return -1;}
    if(top_k<=0)top_k=10;if(offset<0)offset=0;if(k_const<=0)k_const=60;
    size_t ilen=0;char*ib=readall(index_path,&ilen);if(!ib){if(allow_lexical_fallback){snprintf(error,error_len,"semantic resource unavailable and live lexical fallback is not implemented in this prototype");free(ib);return -1;}snprintf(error,error_len,"semantic resource unavailable: %s",index_path);return -1;}
    char jerr[256];HoloJson*rootj=holo_json_parse(ib,ilen,jerr,sizeof(jerr));free(ib);if(!rootj){snprintf(error,error_len,"semantic index JSON error: %s",jerr);return -1;}const HoloJsonValue*root=holo_json_root(rootj);
    const HoloJsonValue*ct=holo_json_get(root,"contract");size_t cl=0;const char*cs=ct?holo_json_get_string(ct,&cl):NULL;if(!cs||cl!=24||memcmp(cs,"holo.semantic.index.v1",22)!=0){/* accept exact below */}
    if(!cs||cl!=22||memcmp(cs,"holo.semantic.index.v1",22)!=0){holo_json_free(rootj);snprintf(error,error_len,"index contract must be holo.semantic.index.v1");return -1;}
    const HoloJsonValue*model=holo_json_get(root,"model");if(!model||holo_json_type(model)!=HOLO_JSON_OBJECT){holo_json_free(rootj);snprintf(error,error_len,"model description missing");return -1;}
    const char*mid_s=NULL;size_t midl=0;const HoloJsonValue*mid=holo_json_get(model,"id");if(!mid||holo_json_type(mid)!=HOLO_JSON_STRING){holo_json_free(rootj);snprintf(error,error_len,"model id missing");return -1;}mid_s=holo_json_get_string(mid,&midl);
    long long dimll=0;const HoloJsonValue*dimv=holo_json_get(model,"dim");if(!dimv||holo_json_get_integer(dimv,&dimll)!=1||dimll<1||dimll>4096){holo_json_free(rootj);snprintf(error,error_len,"model dim invalid");return -1;}int dim=(int)dimll;
    const HoloJsonValue*rev=holo_json_get(model,"revision");const char*rev_s=NULL;size_t revl=0;if(rev&&holo_json_type(rev)==HOLO_JSON_STRING)rev_s=holo_json_get_string(rev,&revl);
    /* parse query vector */
    double*qv=(double*)calloc((size_t)dim,sizeof(double));int qcnt=0;const char*p=query_vec;while(*p&&qcnt<dim+1){while(*p==','||*p==' ')p++;char*end=NULL;double v=strtod(p,&end);if(end==p)break;if(!isfinite(v)){free(qv);holo_json_free(rootj);snprintf(error,error_len,"query vector contains non-finite value");return -1;}if(qcnt<dim)qv[qcnt]=v;qcnt++;p=end;}if(qcnt!=dim){free(qv);holo_json_free(rootj);snprintf(error,error_len,"query vector dimension mismatch (want %d)",dim);return -1;}double qnorm=0;for(int i=0;i<dim;i++)qnorm+=qv[i]*qv[i];if(!(qnorm>0.0)){free(qv);holo_json_free(rootj);snprintf(error,error_len,"query vector is zero");return -1;}qnorm=sqrt(qnorm);
    const HoloJsonValue*segs=holo_json_get(root,"segments");if(!segs||holo_json_type(segs)!=HOLO_JSON_ARRAY){free(qv);holo_json_free(rootj);snprintf(error,error_len,"segments array missing");return -1;}size_t ns=holo_json_size(segs);if(ns==0){free(qv);holo_json_free(rootj);snprintf(error,error_len,"index has no segments");return -1;}
    Seg*arr=(Seg*)calloc(ns,sizeof(Seg));for(size_t i=0;i<ns;i++){const HoloJsonValue*e=holo_json_at(segs,i);Seg*s=&arr[i];s->idx=i;long long v=0;
        if(!e||holo_json_type(e)!=HOLO_JSON_OBJECT||holo_json_get_integer(holo_json_get(e,"row_key"),&v)!=1){snprintf(error,error_len,"segment row_key invalid");goto bad;}s->row_key=v;
        if(holo_json_get_integer(holo_json_get(e,"segment_index"),&v)!=1){snprintf(error,error_len,"segment_index invalid");goto bad;}s->seg_index=(int)v;
        if(holo_json_get_integer(holo_json_get(e,"byte_start"),&s->bs)!=1||holo_json_get_integer(holo_json_get(e,"byte_end"),&s->be)!=1||s->bs<0||s->be<s->bs){snprintf(error,error_len,"segment byte range invalid");goto bad;}
        size_t tl=0;const HoloJsonValue*tv=holo_json_get(e,"text");if(!tv||holo_json_type(tv)!=HOLO_JSON_STRING){snprintf(error,error_len,"segment text missing");goto bad;}const char*tx=holo_json_get_string(tv,&tl);if((size_t)s->bs>tl||(size_t)s->be>tl){snprintf(error,error_len,"segment byte range outside text");goto bad;}s->text=dn(tx,tl);s->tlen=tl;if(!sem_utf8_boundary(s->text,s->tlen,(size_t)s->bs)||!sem_utf8_boundary(s->text,s->tlen,(size_t)s->be)){snprintf(error,error_len,"segment byte range cuts a UTF-8 code point");goto bad;}
        if(holo_json_get_integer(holo_json_get(e,"original_byte_start"),&s->obs)!=1||holo_json_get_integer(holo_json_get(e,"original_byte_end"),&s->obe)!=1){snprintf(error,error_len,"segment original byte coordinates missing (legacy index; rebuild with original_byte_start/end)");goto bad;}
        if(s->obs<0||s->obe<s->obs||(s->obe-s->obs)!=(s->be-s->bs)){snprintf(error,error_len,"segment original byte range invalid");goto bad;}
        const HoloJsonValue*lr=holo_json_get(e,"lexical_rank");long long lrv=0;s->lex_rank=-1;if(lr&&holo_json_type(lr)==HOLO_JSON_INTEGER&&holo_json_get_integer(lr,&lrv)==1&&lrv>0)s->lex_rank=(int)lrv;
        const HoloJsonValue*vv=holo_json_get(e,"vector");if(!vv||holo_json_type(vv)!=HOLO_JSON_ARRAY||holo_json_size(vv)!=(size_t)dim){snprintf(error,error_len,"segment vector dimension mismatch (want %d)",dim);goto bad;}s->dim=dim;s->vec=(double*)calloc((size_t)dim,sizeof(double));double norm=0;
        for(int d=0;d<dim;d++){double x=0;const HoloJsonValue*ev=holo_json_at(vv,(size_t)d);if(ev&&holo_json_type(ev)==HOLO_JSON_INTEGER){long long iv=0;if(holo_json_get_integer(ev,&iv)==1)x=(double)iv;else goto bad;}else if(holo_json_get_real(ev,&x)!=1||!isfinite(x)){snprintf(error,error_len,"segment vector has non-finite value");goto bad;}s->vec[d]=x;norm+=x*x;}
        if(!(norm>0.0)){snprintf(error,error_len,"segment vector is zero");goto bad;}norm=sqrt(norm);double dot=0;for(int d=0;d<dim;d++)dot+=s->vec[d]*qv[d];s->cosine=dot/(norm*qnorm);if(cosine_fn){s->cosine=cosine_fn(s->vec,qv,dim,cosine_ctx);if(!isfinite(s->cosine)){snprintf(error,error_len,"semantic plugin cosine failed (operator returned no finite value)");goto bad;}}
    }
    /* semantic ordering and per-row best segment */
    Seg**semord=(Seg**)malloc(ns*sizeof(Seg*));for(size_t i=0;i<ns;i++)semord[i]=&arr[i];qsort(semord,ns,sizeof(Seg*),cmp_sem);
    /* rows: collect unique row keys sorted asc */
    long long*rows=(long long*)malloc(ns*sizeof(long long));size_t nr=0;for(size_t i=0;i<ns;i++){int dup=0;for(size_t k=0;k<nr;k++)if(rows[k]==arr[i].row_key)dup=1;if(!dup)rows[nr++]=arr[i].row_key;}for(size_t i=1;i<nr;i++){long long x=rows[i];size_t j=i;while(j>0&&rows[j-1]>x){rows[j]=rows[j-1];j--;}rows[j]=x;}
    typedef struct RS { long long row; int sem_rank; int lex_rank; Seg*best_sem; Seg*best_lex; double rrf; } RS;
    RS*rs=(RS*)calloc(nr,sizeof(RS));for(size_t i=0;i<nr;i++){rs[i].row=rows[i];rs[i].sem_rank=0;rs[i].lex_rank=0;}
    /* semantic per-row rank by best cosine (ordered rows) */
    long long*roworder=(long long*)malloc(nr*sizeof(long long));for(size_t i=0;i<nr;i++)roworder[i]=rows[i];
    for(size_t i=1;i<nr;i++){long long x=roworder[i];size_t j=i;while(j>0){double ca=-2,cb=-2;Seg*ba=NULL;for(size_t z=0;z<ns;z++)if(arr[z].row_key==roworder[j-1]&&(ba==NULL||arr[z].cosine>ca)){ca=arr[z].cosine;ba=&arr[z];}Seg*bb=NULL;for(size_t z=0;z<ns;z++)if(arr[z].row_key==x&&(bb==NULL||arr[z].cosine>cb)){cb=arr[z].cosine;bb=&arr[z];}if(ca<cb||(ca==cb&&roworder[j-1]>x)){roworder[j]=roworder[j-1];j--;}else break;}roworder[j]=x;}
    for(size_t ri=0;ri<nr;ri++){long long row=roworder[ri];Seg*best=NULL;for(size_t z=0;z<ns;z++)if(arr[z].row_key==row&&(best==NULL||arr[z].cosine>best->cosine))best=&arr[z];for(size_t k=0;k<nr;k++)if(rs[k].row==row){rs[k].sem_rank=(int)ri+1;rs[k].best_sem=best;}}
    /* lexical per-row rank by lowest lexical_rank (rows without lexical omitted) */
    int lexcount=0;long long*lord=(long long*)malloc(nr*sizeof(long long));for(size_t i=0;i<nr;i++){int has=0;for(size_t z=0;z<ns;z++)if(arr[z].row_key==rows[i]&&arr[z].lex_rank>0)has=1;if(has)lord[lexcount++]=rows[i];}
    for(size_t i=1;i<(size_t)lexcount;i++){long long x=lord[i];size_t j=i;while(j>0){int ra=1000000000,rb=1000000000;for(size_t z=0;z<ns;z++)if(arr[z].row_key==lord[j-1]&&arr[z].lex_rank>0&&arr[z].lex_rank<ra)ra=arr[z].lex_rank;for(size_t z=0;z<ns;z++)if(arr[z].row_key==x&&arr[z].lex_rank>0&&arr[z].lex_rank<rb)rb=arr[z].lex_rank;if(ra>rb||(ra==rb&&lord[j-1]>x)){lord[j]=lord[j-1];j--;}else break;}lord[j]=x;}
    for(int ri=0;ri<lexcount;ri++){long long row=lord[ri];Seg*best=NULL;for(size_t z=0;z<ns;z++)if(arr[z].row_key==row&&arr[z].lex_rank>0&&(best==NULL||arr[z].lex_rank<best->lex_rank))best=&arr[z];for(size_t k=0;k<nr;k++)if(rs[k].row==row){rs[k].lex_rank=ri+1;rs[k].best_lex=best;}}
    for(size_t i=0;i<nr;i++){double f=0;if(rs[i].sem_rank>0)f+=1.0/((double)k_const+rs[i].sem_rank);if(rs[i].lex_rank>0)f+=1.0/((double)k_const+rs[i].lex_rank);rs[i].rrf=f;}
    B out={0};bf(&out,"{\"contract\":\"holo.semantic.search.v1\",");if(plugin_mode)bs(&out,"\"plugin\":{\"capability\":\"text_semantic.v1\",\"op\":\"cosine\",\"vector_precision\":\"f32\"},");bf(&out,"\"channel\":\"%s\",\"model\":{\"id\":",sem?"semantic":lex?"lexical":"hybrid");bj(&out,mid_s,midl);bf(&out,",\"dim\":%d,\"revision\":",dim);if(rev_s)bj(&out,rev_s,revl);else bs(&out,"null");bs(&out,"},\"query_vector\":[");for(int d=0;d<dim;d++){if(d)bs(&out,",");bf(&out,"%.17g",qv[d]);}bs(&out,"],\"k\":");bf(&out,"%d,\"results\":[",k_const);
    /* Output ordering: semantic by cosine (row best), lexical by lex rank, hybrid by rrf desc then row asc; paging. */
    size_t*outidx=(size_t*)malloc(nr*sizeof(size_t));size_t no=0;for(size_t i=0;i<nr;i++){if(sem&&rs[i].sem_rank>0)outidx[no++]=i;else if(lex&&rs[i].lex_rank>0)outidx[no++]=i;else if(hyb&&(rs[i].sem_rank>0||rs[i].lex_rank>0))outidx[no++]=i;}
    /* selection sort by channel score */
    for(size_t i=0;i<no;i++)for(size_t j=i+1;j<no;j++){RS*a=&rs[outidx[i]],*b=&rs[outidx[j]];int sw=0;if(sem){if(a->best_sem->cosine<b->best_sem->cosine)sw=1;else if(a->best_sem->cosine==b->best_sem->cosine&&a->row>b->row)sw=1;}else if(lex){if(a->lex_rank>b->lex_rank)sw=1;else if(a->lex_rank==b->lex_rank&&a->row>b->row)sw=1;}else{if(a->rrf<b->rrf)sw=1;else if(a->rrf==b->rrf&&a->row>b->row)sw=1;}if(sw){size_t t=outidx[i];outidx[i]=outidx[j];outidx[j]=t;}}
    size_t printed=0;for(size_t i=(size_t)offset;i<no&&printed<(size_t)top_k;i++,printed++){RS*r=&rs[outidx[i]];if(printed)bs(&out,",");
        bf(&out,"{\"row_key\":%lld,",r->row);
        if(hyb) bf(&out,"\"rrf\":%.17g,",r->rrf);
        bs(&out,"\"channels\":{");
        if(sem){if(r->sem_rank>0){bf(&out,"\"semantic\":{\"rank\":%d,\"cosine\":%.17g,\"segment_index\":%d,\"segment_byte_start\":%lld,\"segment_byte_end\":%lld,\"original_byte_start\":%lld,\"original_byte_end\":%lld,\"unit\":\"utf8_bytes\",\"text\":",r->sem_rank,r->best_sem->cosine,r->best_sem->seg_index,r->best_sem->bs,r->best_sem->be,r->best_sem->obs,r->best_sem->obe);bj(&out,r->best_sem->text,r->best_sem->tlen);bs(&out,"}");}}
        else if(lex){if(r->lex_rank>0){bf(&out,"\"lexical\":{\"rank\":%d,\"segment_index\":%d,\"segment_byte_start\":%lld,\"segment_byte_end\":%lld,\"original_byte_start\":%lld,\"original_byte_end\":%lld,\"unit\":\"utf8_bytes\",\"text\":",r->lex_rank,r->best_lex->seg_index,r->best_lex->bs,r->best_lex->be,r->best_lex->obs,r->best_lex->obe);bj(&out,r->best_lex->text,r->best_lex->tlen);bs(&out,"}");}}
        else {
            if(r->sem_rank>0){bf(&out,"\"semantic\":{\"rank\":%d,\"cosine\":%.17g,\"segment_index\":%d,\"segment_byte_start\":%lld,\"segment_byte_end\":%lld,\"original_byte_start\":%lld,\"original_byte_end\":%lld,\"unit\":\"utf8_bytes\",\"text\":",r->sem_rank,r->best_sem->cosine,r->best_sem->seg_index,r->best_sem->bs,r->best_sem->be,r->best_sem->obs,r->best_sem->obe);bj(&out,r->best_sem->text,r->best_sem->tlen);bs(&out,"}");}else bs(&out,"\"semantic\":null");
            bs(&out,",");
            if(r->lex_rank>0){bf(&out,"\"lexical\":{\"rank\":%d,\"segment_index\":%d,\"segment_byte_start\":%lld,\"segment_byte_end\":%lld,\"original_byte_start\":%lld,\"original_byte_end\":%lld,\"unit\":\"utf8_bytes\",\"text\":",r->lex_rank,r->best_lex->seg_index,r->best_lex->bs,r->best_lex->be,r->best_lex->obs,r->best_lex->obe);bj(&out,r->best_lex->text,r->best_lex->tlen);bs(&out,"}");}else bs(&out,"\"lexical\":null");
        }
        bs(&out,"},\"reason\":");if(hyb)bs(&out,"\"rrf_fusion\"");else if(sem)bs(&out,"\"semantic_similarity\"");else bs(&out,"\"lexical_rank\"");bs(&out,"}");
    }
    bf(&out,"],\"returned\":%lu,\"total\":%lu}",(unsigned long)printed,(unsigned long)no);*out_json=out.p;
    free(outidx);free(lord);free(roworder);free(rs);free(rows);free(semord);free(arr);for(size_t i=0;i<ns;i++){free(((Seg*)0));}free(qv);holo_json_free(rootj);return 0;
bad:
    for(size_t i=0;i<ns;i++){free(arr[i].text);free(arr[i].vec);}free(arr);free(qv);holo_json_free(rootj);return -1;
}
int holo_semantic_search_json(const char *index_path,const char *query_vec,const char *channel,int top_k,int offset,int k_const,int allow_lexical_fallback,char **out_json,char *error,size_t error_len){
    return semantic_search_impl(index_path,query_vec,channel,top_k,offset,k_const,allow_lexical_fallback,NULL,NULL,0,out_json,error,error_len);
}
int holo_semantic_search_plugin_json(const char *index_path,const char *query_vec,const char *channel,int top_k,int offset,int k_const,int allow_lexical_fallback,HoloSemanticCosineFn cosine_fn,void *cosine_ctx,char **out_json,char *error,size_t error_len){
    if(!cosine_fn){if(error&&error_len)snprintf(error,error_len,"semantic plugin cosine callback missing");if(out_json)*out_json=NULL;return -1;}
    return semantic_search_impl(index_path,query_vec,channel,top_k,offset,k_const,allow_lexical_fallback,cosine_fn,cosine_ctx,1,out_json,error,error_len);
}
void holo_semantic_free(char *p){free(p);}
