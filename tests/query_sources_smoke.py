#!/usr/bin/env python3
"""T06 consumer test: holo.sources.v1 federated search versus merged-bundle
full scan, local/global ranking reversal, provenance, aliases, content
grouping, relocation, replacement, partial results, pagination token, budgets,
and T02/T04/T05 replay over federated sources.

Usage: python -B query_sources_smoke.py <holotheca.exe> <fixture_root>
<fixture_root> is the `tests/fixtures` directory.
"""
import json, os, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from query_bm25_smoke import build

def main():
    exe, fx = sys.argv[1], os.path.abspath(sys.argv[2])
    tmp = tempfile.mkdtemp(prefix='holo-t06-')
    failed = 0; checks = 0
    def check(cond, label, detail=''):
        nonlocal failed, checks
        checks += 1
        if not cond:
            failed += 1
            print('FAIL', label, str(detail)[:600])
    def cli(args, rc=0):
        p = subprocess.run([exe] + args, capture_output=True)
        if p.returncode != rc:
            raise RuntimeError('rc=%d want %d args=%r err=%s' % (p.returncode, rc, args[:5], p.stderr.decode('utf-8', 'replace')[:400]))
        return p
    cols = [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)]
    def mk(path, rows):
        build(path, [('docs', cols, rows)]); return path
    def meta(bundle, query='apple'):
        p = cli(['search', 'text', bundle, '--table', 'docs', '--column', 'body', '--query', query,
                 '--rank', 'bm25', '--top', '1', '--evidence'])
        out = json.loads(p.stdout.decode('utf-8'))
        src = out['results'][0]['evidence']['source']
        return {'package': src['package_id'], 'catalog_sha256': src['catalog_sha256'], 'file_size': src['file_size']}
    def entry(repo, bundle, md, rel=None, **over):
        e = {'repo': repo, 'package': md['package'], 'path': rel or os.path.basename(bundle),
             'table': 'docs', 'column': 'body', 'key': 'id', 'catalog_sha256': md['catalog_sha256'],
             'file_size': md['file_size']}
        e.update(over); return e
    def write_manifest(path, entries):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            json.dump({'version': 1, 'sources': entries}, f, ensure_ascii=False, indent=1)
    def search(manifest, extra):
        p = cli(['search', 'sources', manifest] + extra)
        return json.loads(p.stdout.decode('utf-8'))

    # ---- 1. Four rows split across north/south vs one merged bundle -------
    nrows = [(1, 'apple apple banana'), (2, 'cherry')]
    srows = [(1, 'apple orange'), (2, 'banana apple apple apple')]
    north = mk(os.path.join(tmp, 'north.holobundle'), nrows)
    south = mk(os.path.join(tmp, 'south.holobundle'), srows)
    merged = mk(os.path.join(tmp, 'merged.holobundle'), [(1, nrows[0][1]), (2, nrows[1][1]), (3, srows[0][1]), (4, srows[1][1])])
    nm, sm, mm = meta(north), meta(south), meta(merged)
    m1 = os.path.join(tmp, 'sources.json')
    write_manifest(m1, [entry('north', north, nm), entry('south', south, sm)])
    out = search(m1, ['--query', 'apple'])
    fed = out['results']
    check(len(fed) == 3 and sorted((r['repo'], r['key'], r['text']) for r in fed) ==
          [('north', 1, 'apple apple banana'), ('south', 1, 'apple orange'), ('south', 2, 'banana apple apple apple')],
          'federated results preserve repo/key/text', [(r['repo'], r['key'], r['text']) for r in fed])
    check(out['global']['N'] == 4 and out['global']['df'] == {'apple': 3} and
          abs(out['global']['avgdl'] - 2.5) < 1e-12 and len(out['results'][0]['catalog_sha256']) == 64,
          'global corpus stats and source version', out['global'])
    p = cli(['sql', merged, "SELECT id, BM25(body,'apple') AS score FROM docs WHERE MATCH_ANY(body,'apple') ORDER BY score DESC, id ASC"])
    merged_rows = json.loads(p.stdout.decode('utf-8'))
    f_scores = sorted(r['score'] for r in fed)
    m_scores = sorted(r['score'] for r in merged_rows)
    check(len(f_scores) == len(m_scores) and all(abs(a - b) < 1e-12 for a, b in zip(f_scores, m_scores)),
          'federated global BM25 scores equal merged single-bundle scores', (f_scores, m_scores))
    # provenance fields
    check(all(r['table'] == 'docs' and r['column'] == 'body' and r['key_column'] == 'id' and 'row_index' in r for r in fed),
          'per-result provenance fields present')

    # ---- 2. Local ranking vs global ranking reversal ----------------------
    amap = [(1, 'apple apple apple banana'), (2, 'apple noise noise banana banana')]
    asouth = [(1, 'noise apple apple apple noise cherry cherry'),
              (2, 'banana apple cherry apple apple apple apple banana noise')]
    rn = mk(os.path.join(tmp, 'rev_north.holobundle'), amap)
    rs = mk(os.path.join(tmp, 'rev_south.holobundle'), asouth)
    rnm, rsm = meta(rn), meta(rs, 'banana')
    mrev = os.path.join(tmp, 'rev.json')
    write_manifest(mrev, [entry('north', rn, rnm), entry('south', rs, rsm)])
    p = cli(['sql', rn, "SELECT id, BM25(body,'apple banana') AS score FROM docs WHERE MATCH_ANY(body,'apple banana') ORDER BY score DESC, id ASC"])
    local = json.loads(p.stdout.decode('utf-8'))
    check(local[0]['id'] == 1 and local[0]['score'] > local[1]['score'], 'local north ranks doc A first', local)
    glob = search(mrev, ['--query', 'apple banana'])
    gids = [r['repo'] + ':' + str(r['key']) for r in glob['results']]
    check('north:2' in gids and 'north:1' in gids and gids.index('north:2') < gids.index('north:1'),
          'global ranking reverses north A/B order (B before A)', gids)

    # ---- 3. Same content in different repos; duplicate manifest alias -----
    dn = mk(os.path.join(tmp, 'dup_north.holobundle'), [(1, 'shared text')])
    ds = mk(os.path.join(tmp, 'dup_south.holobundle'), [(1, 'shared text')])
    dnm, dsm = meta(dn, 'shared'), meta(ds, 'shared')
    mdup = os.path.join(tmp, 'dup.json')
    write_manifest(mdup, [entry('north', dn, dnm), entry('south', ds, dsm), entry('north', dn, dnm)])
    dout = search(mdup, ['--query', 'shared'])
    check(len(dout['results']) == 2 and sorted(r['repo'] for r in dout['results']) == ['north', 'south'] and
          len(dout['sources']) == 2, 'duplicate alias counted once; same bytes keep two identities', dout['results'])
    g = search(mdup, ['--query', 'shared', '--group-by-content'])
    check(len(g['results']) == 1 and len(g['results'][0]['sources']) == 2 and
          sorted(x['repo'] for x in g['results'][0]['sources']) == ['north', 'south'],
          'group-by-content keeps one row with complete provenance list', g['results'])

    # ---- 4. Relocation keeps identity/results -----------------------------
    moved = os.path.join(tmp, 'moved')
    os.makedirs(moved)
    for f in ['north.holobundle', 'south.holobundle', 'sources.json']:
        shutil.copy2(os.path.join(tmp, f), os.path.join(moved, f))
    out_moved = search(os.path.join(moved, 'sources.json'), ['--query', 'apple'])
    check(out_moved['snapshot_id'] == out['snapshot_id'] and
          [(r['repo'], r['key'], r['score']) for r in out_moved['results']] == [(r['repo'], r['key'], r['score']) for r in fed],
          'moved directory reopens with same snapshot/results')

    # ---- 5. Offline / bad package / partial results -----------------------
    ms_bad = os.path.join(tmp, 'missing.json')
    write_manifest(ms_bad, [entry('north', north, nm), entry('south', south, sm, path='missing.holobundle')])
    p = cli(['search', 'sources', ms_bad, '--query', 'apple'], rc=1)
    check(b'required source unavailable' in p.stderr and b'south' in p.stderr, 'offline required source fails whole search', p.stderr[:300])
    part = search(ms_bad, ['--query', 'apple', '--allow-partial'])
    bads = [s for s in part['sources'] if not s['participating']]
    check(part['partial'] is True and len(bads) == 1 and bads[0]['repo'] == 'south' and 'offline' in bads[0]['reason'] and
          all(r['repo'] == 'north' for r in part['results']) and part['global']['N'] == 2,
          'allow-partial lists excluded source, reason and actual stats', part)
    mp = os.path.join(tmp, 'badpkg.json')
    write_manifest(mp, [entry('north', north, nm), entry('south', south, sm, package='wrong-package')])
    p = cli(['search', 'sources', mp, '--query', 'apple'], rc=1)
    check(b'package_id_mismatch' in p.stderr, 'bad package identity rejected', p.stderr[:300])
    badsha = os.path.join(tmp, 'badsha.json')
    write_manifest(badsha, [entry('north', north, nm), entry('south', south, sm, catalog_sha256='0' * 64)])
    p = cli(['search', 'sources', badsha, '--query', 'apple'], rc=1)
    check(b'catalog_sha256_mismatch' in p.stderr, 'catalog digest mismatch rejected', p.stderr[:300])

    # ---- 6. Stable pagination and replacement detection -------------------
    page1 = search(m1, ['--query', 'apple', '--top', '1'])
    tok = page1['snapshot_id']
    page2 = search(m1, ['--query', 'apple', '--top', '1', '--offset', '1', '--page-token', tok])
    check(len(page1['results']) == 1 and len(page2['results']) == 1 and page2['snapshot_id'] == tok and
          page2['results'][0]['key'] != page1['results'][0]['key'], 'stable pages share snapshot token and differ in rows', (page1['results'], page2['results']))
    # replace south content, update manifest expected identity
    south2 = mk(os.path.join(tmp, 'south2.holobundle'), [(1, 'orange'), (2, 'banana')])
    sm2 = meta(south2, 'orange')
    m2 = os.path.join(tmp, 'sources-v2.json')
    write_manifest(m2, [entry('north', north, nm), entry('south', south2, sm2, path='south2.holobundle')])
    out2 = search(m2, ['--query', 'apple', '--top', '1', '--offset', '1'])
    check(out2['snapshot_id'] != tok, 'replacement changes snapshot id', (tok, out2['snapshot_id']))
    p = cli(['search', 'sources', m2, '--query', 'apple', '--top', '1', '--offset', '1', '--page-token', tok], rc=1)
    check(b'stale page token' in p.stderr, 'stale page token rejected after replacement', p.stderr[:300])
    # ---- 7. Tiny budgets / no valid sources --------------------------------
    p = cli(['search', 'sources', m1, '--query', 'apple', '--max-handles', '1'], rc=1)
    check(b'required source unavailable' in p.stderr and b'handle_budget_exceeded' in p.stderr, 'max-handles tiny budget fails explicitly', p.stderr[:300])
    part2 = search(m1, ['--query', 'apple', '--max-handles', '1', '--allow-partial'])
    check(part2['partial'] is True and any(s.get('reason') == 'handle_budget_exceeded' for s in part2['sources']), 'tiny budget with allow-partial reports excluded source', part2['sources'])
    p = cli(['search', 'sources', m1, '--query', 'apple', '--max-steps', '1'], rc=1)
    check(b'budget exceeded' in p.stderr, 'scan cancellation/timeout budget fails explicitly', p.stderr[:300])

    # ---- 8. Extensions: NFC, dictionary transform, fuzzy over sources -----
    nfc_b = mk(os.path.join(tmp, 'nfc.holobundle'), [(1, 'cafe\u0301')])
    nfcm = meta(nfc_b, 'cafe')
    mn = os.path.join(tmp, 'nfc.json'); write_manifest(mn, [entry('nfc', nfc_b, nfcm)])
    z = search(mn, ['--query', 'caf\u00e9'])
    check(len(z['results']) == 0, 'federated original profile does not match precomposed query', z['results'])
    z = search(mn, ['--query', 'caf\u00e9', '--profile', 'nfc'])
    check(len(z['results']) == 1, 'federated NFC profile matches decomposed source', z['results'])
    tr_b = mk(os.path.join(tmp, 'trad.holobundle'), [(1, '圖書館')])
    trm = meta(tr_b, '圖書館')
    mt = os.path.join(tmp, 'trad.json'); write_manifest(mt, [entry('trad', tr_b, trm)])
    dict = os.path.join(fx, 't04', 'tradsimpl.tsv')
    z = search(mt, ['--query', '图书馆', '--dict', dict])
    check(len(z['results']) == 1 and z['results'][0]['text'] == '圖書館' and z['results'][0]['key'] == 1,
          'federated T04 transform matches 图书馆 to 圖書館 and keeps original text', z['results'])
    z = search(m1, ['--query', 'appl', '--fuzzy', '1'])
    check(len(z['results']) == 3 and all(r.get('fuzzy_distance') == 1 for r in z['results']) and
          z['ranking'] == 'bm25_global+fuzzy', 'federated fuzzy 1 over sources returns distance 1 hits', [(r['repo'], r['key'], r.get('fuzzy_distance')) for r in z['results']])

    print('query_sources_smoke: %s - %d checks, %d failed' % ('PASS' if failed == 0 else 'FAIL', checks, failed))
    if '--keep' not in sys.argv:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if failed == 0 else 1)

if __name__ == '__main__':
    main()
