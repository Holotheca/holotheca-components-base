#!/usr/bin/env python3
"""T08 local-table pinyin consumer test."""
import json, os, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from query_bm25_smoke import build

def main():
    exe, table = sys.argv[1], os.path.abspath(sys.argv[2])
    tmp = tempfile.mkdtemp(prefix='holo-t08-')
    bundle = os.path.join(tmp, 'py.holobundle')
    rows = [(1,'重庆'),(2,'重要'),(3,'银行'),(4,'行走'),(5,'音乐'),(6,'快乐'),(7,'西安'),(8,'先'),(9,'女'),(10,'努'),(11,'chongqing')]
    build(bundle, [('docs',[('id','INTEGER',True,True),('body','TEXT',False,False)],rows)])
    failed=0; checks=0
    def check(cond,label,detail=''):
        nonlocal failed,checks
        checks+=1
        if not cond: failed+=1; print('FAIL',label,str(detail)[:500])
    def run(q, extra=None, rc=0):
        args=[exe,'search','pinyin',bundle,'--table','docs','--column','body','--query',q,'--pinyin-table',table]+(extra or [])
        p=subprocess.run(args,capture_output=True)
        if p.returncode!=rc: raise RuntimeError('rc=%d want %d args=%r err=%s'%(p.returncode,rc,args[-5:],p.stderr.decode('utf-8','replace')[:300]))
        if rc==0:
            try: return p,json.loads(p.stdout.decode('utf-8'))
            except Exception: print('RAWOUT',repr(p.stdout.decode('utf-8','replace')[:900])); raise
        return p,None
    def ids(out): return [r['row_index']+1 for r in out['results']]
    # untoned input requires explicit ignore-tone mode
    p,_=run('chongqing',rc=1); check(b'strict tone mode requires a tone' in p.stderr,'strict without tone rejected explicitly',p.stderr[:200])
    _,out=run('chongqing',['--tone','ignore']); check(ids(out)==[1],'chongqing ignore tone -> 重庆',ids(out))
    _,out=run('chóng qìng'); check(ids(out)==[1],'tone-marked chóng qìng -> 重庆',ids(out))
    _,out=run('chong2 qing4'); check(ids(out)==[1],'numeric chong2 qing4 -> 重庆',ids(out))
    r=out['results'][0]; check(r['matched_pronunciation']=='chong2 qing4' and r['original_byte_start']==0 and r['original_byte_end']==6 and
        r['matched_snippet']=='重庆' and r['syllable_start']==0 and r['syllable_end']==1 and r['tone_mode']=='strict' and
        out['resource']['sha256'].startswith('sha256:') and r['matched_syllables']==['chong2','qing4'],
        'result carries pronunciation, syllable range, original bytes, digest',r)
    _,out=run('chong2 qing2'); check(ids(out)==[],'strict tone mismatch rejects 重庆',ids(out))
    _,out=run('chong2 qing2',['--tone','ignore']); check(ids(out)==[1],'ignore tone accepts mismatched tone',ids(out))
    for q,want in [('zhong4 yao4',2),('yin2 hang2',3),('xing2 zou3',4),('yin1 yue4',5),('kuai4 le4',6)]:
        _,out=run(q); check(ids(out)==[want],'phrase polyphone %s -> row %d'%(q,want),ids(out))
    _,out=run('xi1 an1'); check(ids(out)==[7],'xi1 an1 -> 西安',ids(out))
    _,out=run('xian1'); check(ids(out)==[8],'xian1 -> 先 not 西安',ids(out))
    _,out=run('nü3'); check(ids(out)==[9],'nü3 -> 女',ids(out))
    _,out=run('nv3'); check(ids(out)==[9],'nv3 -> 女',ids(out))
    _,out=run('nu3'); check(ids(out)==[10],'nu3 -> 努 not 女',ids(out))
    # latin input distinction
    _,out=run('chongqing',['--input','latin']); check(ids(out)==[11] and out['results'][0]['reason']=='literal_exact','latin input matches literal Latin row only',ids(out))
    _,out=run('chongqing',['--tone','ignore']); check(11 not in ids(out),'pinyin input does not match Latin original',ids(out))
    # replacement changes resource digest
    t2=os.path.join(tmp,'pinyin2.tsv'); open(t2,'wb').write(open(table,'rb').read()+b'# replacement marker\n')
    p=subprocess.run([exe,'search','pinyin',bundle,'--table','docs','--column','body','--query','chong2 qing4','--pinyin-table',t2],capture_output=True)
    out2=json.loads(p.stdout.decode('utf-8')); check(out2['resource']['sha256']!=out['resource']['sha256'],'replacement table changes digest',out2['resource'])
    p2=subprocess.run([exe,'search','pinyin',bundle,'--table','docs','--column','body','--query','chong2 qing4','--pinyin-table',os.path.join(tmp,'missing.tsv')],capture_output=True)
    check(p2.returncode==1 and b'pinyin resource unavailable' in p2.stderr,'missing table fails explicitly',p2.stderr[:200])
    print('query_pinyin_smoke: %s - %d checks, %d failed'%('PASS' if failed==0 else 'FAIL',checks,failed))
    if '--keep' not in sys.argv: shutil.rmtree(tmp,ignore_errors=True)
    sys.exit(0 if failed==0 else 1)
if __name__=='__main__': main()
