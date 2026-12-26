"""A returned source position always identifies the original row, even past NULLs."""
from pathlib import Path
import json, subprocess, sys, tempfile
from query_bm25_smoke import build

exe = Path(sys.argv[1]).resolve()
failed = []
def check(name, ok):
    print('PASS' if ok else 'FAIL', name)
    if not ok:
        failed.append(name)

def search(*args):
    p = subprocess.run([exe, 'search', *args], cwd=base, capture_output=True)
    if p.returncode:
        raise RuntimeError(p.stderr.decode('utf8', 'replace'))
    return json.loads(p.stdout)

with tempfile.TemporaryDirectory(prefix='source-positions-') as tmp:
    base = Path(tmp)
    b = base/'rows.holobundle'
    docs = [None, '', '上海', None, '申城', None, 'car', 'train', None, 'train']
    build(b, [('docs', [('id','INTEGER',True,True),('body','TEXT',False,False)],
                [(11+i,v) for i,v in enumerate(docs)])])
    entry = dict(repo='east', package='t01-bm25-fixture', table='docs', key='id',
                 column='body', path=b.name, file_size=b.stat().st_size,
                 catalog_sha256=b.read_bytes()[72:104].hex())
    (base/'m.json').write_text(json.dumps(dict(version=1, sources=[entry])), encoding='utf8')
    src = ['sources', 'm.json', '--query', 'train']
    cache = ['--cache-dir', 'cache']
    for mode, opts in [('direct', []), ('first', cache), ('repeat', cache),
                       ('fuzzy', cache+['--fuzzy','0'])]:
        x = search(*src, *opts)
        check(mode, [(r['key'],r['row_index']) for r in x['results']]==[(18,7),(20,9)])
        if mode in ('first','repeat'):
            check(mode+' cache', x['sources'][0]['cache']==('hit' if mode=='repeat' else 'miss'))
    grouped = search(*src,*cache,'--group-by-content')
    check('group sources', [v['row_index'] for v in grouped['results'][0]['sources']]==[7,9])
    first = search(*src,*cache,'--top','1')
    second = search(*src,*cache,'--top','1','--offset','1','--page-token',first['snapshot_id'])
    check('page', second['results'][0]['row_index']==9)
    for term, alt, locs in [('上海','申城',[2,4]),('car','train',[6,7,9])]:
        for label, ids in [('comma',['Area,Entry','City']),('long',[f'region-{i:03}-business-term' for i in range(28)]),
                           ('sentinel',['__exact__']),('escape',['a"b','c\\d','R10','R1','R1'])]:
            (base/'dict.tsv').write_text(''.join(
                f'{term}\t{alt}\tforward\t*\t{0.9 if i==len(ids)-1 else 0.3}\t{rid}\tx\n'
                for i,rid in enumerate(ids)), encoding='utf8')
            try:
                x = search('synonyms',b,'--table','docs','--column','body','--query',term,'--dict','dict.tsv')
            except (RuntimeError,json.JSONDecodeError) as err:
                print(str(err)[:120])
                check(term+' '+label+' valid output',False)
                continue
            check(term+' '+label+' row',sorted(r['row_index'] for r in x['results'])==locs)
            g = next(r for r in x['results'] if r['text']==alt)['groups'][0]
            check(term+' '+label+' attribution', g['rule_ids']==list(dict.fromkeys(ids))
                  and abs(g['weight']-.9)<1e-8 and not g['matched_original'])
if failed:
    raise SystemExit(str(failed))
print('source positions and attribution passed')
