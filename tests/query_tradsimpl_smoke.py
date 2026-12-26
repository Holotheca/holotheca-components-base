#!/usr/bin/env python3
"""T04 consumer test: dictionary-driven traditional/simplified canonicalisation
through `holotheca search text --transform tradsimpl --dict ...` and the
test-only t04-transform-host detail output.

Usage: python -B query_tradsimpl_smoke.py <holotheca.exe> <t04-transform-host.exe> <tradsimpl.tsv>
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from query_bm25_smoke import build

def main():
    exe, host, tsv = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3])
    tmp = tempfile.mkdtemp(prefix='holo-t04-')
    bundle = os.path.join(tmp, 't04.holobundle')
    rows = [
        (1, '圖書館'), (2, '图书馆'), (3, '中國'), (4, '中国'),
        (5, '頭髮'), (6, '头发'), (7, '發展'), (8, '发展'),
        (9, '皇后'), (10, '後來'), (11, '乾隆'), (12, '乾燥'), (13, '干燥'),
    ]
    build(bundle, [('docs', [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)], rows)])
    failed = 0; checks = 0
    def check(cond, label, detail=''):
        nonlocal failed, checks
        checks += 1
        if not cond:
            failed += 1
            print('FAIL', label, str(detail)[:500])
    def search(query, transform=True, dict_path=tsv, extra=None):
        args = [exe, 'search', 'text', bundle, '--table', 'docs', '--column', 'body',
                '--query', query, '--rank', 'bm25', '--top', '20', '--evidence', '--all-terms']
        if transform:
            args += ['--transform', 'tradsimpl', '--dict', dict_path]
        args += extra or []
        return subprocess.run(args, capture_output=True)
    def ids_for(query, transform=True, dict_path=tsv):
        p = search(query, transform, dict_path)
        if p.returncode != 0:
            raise RuntimeError('search failed %r rc=%d %s' % (query, p.returncode, p.stderr.decode('utf-8', 'replace')[:300]))
        out = json.loads(p.stdout.decode('utf-8'))
        return out, sorted(r['row']['id'] for r in out['results'])
    def host_transform(text, dict_path=tsv):
        tf = os.path.join(tmp, 'text.txt')
        open(tf, 'wb').write(text.encode('utf-8'))
        p = subprocess.run([host, '--dict', dict_path, '--text-file', tf], capture_output=True)
        if p.returncode != 0:
            raise RuntimeError('host failed: ' + p.stderr.decode('utf-8', 'replace')[:300])
        return json.loads(p.stdout.decode('utf-8'))

    tsv_sha = hashlib.sha256(open(tsv, 'rb').read()).hexdigest()
    # 1. Bidirectional pairs: traditional and simplified queries both find both spellings.
    for q, want in [('图书馆', [1, 2]), ('圖書館', [1, 2]),
                    ('中国', [3, 4]), ('中國', [3, 4]),
                    ('头发', [5, 6]), ('頭髮', [5, 6]),
                    ('发展', [7, 8]), ('發展', [7, 8])]:
        out, ids = ids_for(q)
        check(ids == want, 'tradsimpl pair query %s' % q, ids)
    # 2. Evidence: original bytes preserved, transform identity/digest recorded.
    out, ids = ids_for('图书馆')
    r1 = [r for r in out['results'] if r['row']['id'] == 1][0]
    ev = r1['evidence']
    check(r1['row']['body'] == '圖書館' and ev['matched_ranges'][0]['byte_start'] == 0 and
          ev['matched_ranges'][0]['byte_end'] == 9, 'traditional original preserved + bytes [0,9)', ev['matched_ranges'])
    check(ev['analysis']['transform'] == 'tradsimpl' and ev['analysis']['rules_digest'] == 'sha256:' + tsv_sha,
          'evidence transform + rules digest', ev['analysis'])
    out_plain, _ = ids_for('图书馆', transform=False)
    plain_digest = out_plain['results'][0]['evidence']['analysis']['digest'] if out_plain['results'] else None
    check(ev['analysis']['digest'] != plain_digest, 'transform changes combined analysis digest', (ev['analysis']['digest'], plain_digest))
    # 3. Phrase/ambiguity protection: 皇后 must not become 皇後; 乾隆 vs 乾燥; 後來.
    for q, want in [('皇后', [9]), ('后来', [10]), ('後來', [10]), ('乾隆', [11]),
                    ('干燥', [12, 13]), ('乾燥', [12, 13])]:
        out, ids = ids_for(q)
        check(ids == want, 'phrase/ambiguity query %s' % q, ids)
    out, ids = ids_for('乾')
    check(12 not in ids and 13 not in ids, 'single ambiguous 乾 is not expanded to 干', ids)
    # 4. Host detail: original word, equivalent word, rule id, original byte range.
    h = host_transform('圖書館')
    check(h['transformed'] == '图书馆' and h['hits'] and h['hits'][0]['source'] == '圖書館' and
          h['hits'][0]['target'] == '图书馆' and h['hits'][0]['rule_id'] == 'P001' and
          h['hits'][0]['original_start'] == 0 and h['hits'][0]['original_end'] == 9 and h['hits'][0]['changed'] is True,
          'host 圖書館 detail', h)
    h = host_transform('皇后')
    check(h['transformed'] == '皇后' and h['hits'] and h['hits'][0]['rule_id'] == 'P005' and h['hits'][0]['changed'] is False,
          'host 皇后 protected phrase', h)
    h = host_transform('後來')
    check(h['transformed'] == '后来' and h['hits'][0]['rule_id'] == 'P006', 'host 後來 -> 后来', h)
    h = host_transform('乾隆')
    check(h['transformed'] == '乾隆' and h['hits'][0]['rule_id'] == 'P007' and h['hits'][0]['changed'] is False,
          'host 乾隆 protected phrase', h)
    h = host_transform('乾燥')
    check(h['transformed'] == '干燥' and h['hits'][0]['rule_id'] == 'P008' and h['hits'][0]['changed'] is True,
          'host 乾燥 -> 干燥', h)
    for src, dst, rid in [('發', '发', 'C007'), ('髮', '发', 'C006'), ('後', '后', 'C008')]:
        h = host_transform(src)
        check(h['transformed'] == dst and h['hits'] and h['hits'][0]['rule_id'] == rid, 'host single %s -> %s' % (src, dst), h)
    for unchanged in ['发', '后', '乾']:
        h = host_transform(unchanged)
        check(h['transformed'] == unchanged and h['hits'] == [], 'host conservative unchanged %s' % unchanged, h)
    # 5. Dictionary replacement changes rules digest and combined analysis digest.
    tsv2 = os.path.join(tmp, 'tradsimpl-v2.tsv')
    open(tsv2, 'wb').write(open(tsv, 'rb').read() + b'# replacement marker\n')
    h2 = host_transform('圖書館', tsv2)
    check(h2['rules_digest'] != h['rules_digest'] and h2['transformed'] == '图书馆', 'dictionary replacement digest changes', h2['rules_digest'])
    out2, _ = ids_for('图书馆', dict_path=tsv2)
    d2 = out2['results'][0]['evidence']['analysis']['digest']
    check(d2 != ev['analysis']['digest'], 'replacement dictionary changes combined analysis digest', (d2, ev['analysis']['digest']))
    # 6. Missing dictionary resource is a capability error, never silent off.
    p = search('图书馆', transform=True, dict_path=os.path.join(tmp, 'missing.tsv'))
    check(p.returncode == 3 and b'E_CAPABILITY_UNAVAILABLE' in p.stderr and p.stdout == b'',
          'missing dictionary file -> capability unavailable', (p.returncode, p.stderr[:200]))
    p = subprocess.run([exe, 'search', 'text', bundle, '--table', 'docs', '--column', 'body',
                        '--query', '图书馆', '--rank', 'bm25', '--transform', 'tradsimpl'], capture_output=True)
    check(p.returncode == 3 and b'E_CAPABILITY_UNAVAILABLE' in p.stderr, '--transform without --dict -> capability unavailable',
          (p.returncode, p.stderr[:200]))
    # 7. Disabled transform keeps default results (no cross-conversion).
    out_off, ids_off = ids_for('图书馆', transform=False)
    check(ids_off == [2], 'transform off keeps exact-only result', ids_off)

    print('query_tradsimpl_smoke: %s - %d checks, %d failed' % ('PASS' if failed == 0 else 'FAIL', checks, failed))
    if '--keep' not in sys.argv:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if failed == 0 else 1)

if __name__ == '__main__':
    main()
