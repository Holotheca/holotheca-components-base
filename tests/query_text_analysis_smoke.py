#!/usr/bin/env python3
"""T02 end-to-end consumer tests for profiles nfc/compat through SQL and
`holotheca search text`.  Expected values are the P0 fixed examples plus
full-token checks independently computed with Python unicodedata 16.0.0.

Usage: python -B query_text_analysis_smoke.py <holotheca.exe>
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from query_bm25_smoke import build  # fixture writer only

def main():
    exe = sys.argv[1]
    tmp = tempfile.mkdtemp(prefix='holo-t02-')
    bundle = os.path.join(tmp, 'text.holobundle')
    rows = [
        (1, '甲ＡＢＣ乙'), (2, 'e\u0301'), (3, 'Straße'), (4, 'ﬁ'),
        (5, 'ｶﾞ'), (6, 'Ａ　Ｂ'), (7, 'café'), (8, '人人人'), (9, 'İ'),
        (10, 'q\u0301\u0323'), (11, 'ＡＢＣ'), (12, ''), (13, None), (14, 'ẞ'),
    ]
    build(bundle, [('docs', [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)], rows)])
    failed = 0; checks = 0
    def check(cond, label, detail=''):
        nonlocal failed, checks
        checks += 1
        if not cond:
            failed += 1
            print('FAIL', label, str(detail)[:400])
    def search(args):
        return subprocess.run([exe, 'search', 'text', bundle] + args, capture_output=True)
    def sql(statement, profile=None):
        args = [exe, 'sql', bundle]
        if profile is not None:
            args += ['--text-profile', profile]
        args += [statement]
        return subprocess.run(args, capture_output=True)
    def q(statement, profile=None):
        p = sql(statement, profile)
        if p.returncode != 0:
            raise RuntimeError('sql failed rc=%d %s :: %s' % (p.returncode, statement, p.stderr.decode('utf-8', 'replace')[:300]))
        return json.loads(p.stdout.decode('utf-8'))
    def ok_search(args, label, expect_ids):
        p = search(args + ['--rank', 'bm25', '--top', '10', '--evidence'])
        try:
            out = json.loads(p.stdout.decode('utf-8'))
            ids = [r['row']['id'] for r in out.get('results', [])]
            check(p.returncode == 0 and set(expect_ids) <= set(ids) and all(i in ids for i in expect_ids), label, (p.returncode, ids, p.stderr[:200]))
            return out
        except Exception as exc:
            check(False, label, repr(exc) + ' ' + p.stdout[:200].decode('utf-8', 'replace') + ' ' + p.stderr[:200].decode('utf-8', 'replace'))
            return None
    def result(out, rid):
        for r in (out or {}).get('results', []):
            if r['row']['id'] == rid: return r
        return None
    def ranges(r):
        return [(x['byte_start'], x['byte_end'], x.get('hit_kind')) for x in r['evidence']['matched_ranges']]

    # Fixed example 1: compat / abc finds row 1 original bytes [3,12); nfc does not fold width.
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'compat', '--query', 'abc'], 'compat abc finds width row', [1])
    r = result(out, 1)
    check(r is not None and (3, 12, 'term_any') in ranges(r), 'compat abc range [3,12)', r and ranges(r))
    check(r is not None and r['evidence']['analysis']['profile'] == 'compat' and
          r['evidence']['analysis']['id'] == 'holo.analysis.v1:compat' and
          r['evidence']['analysis']['digest'] == 'sha256:e9a40dfdcdec93476c9b5afcf32f9c31c3eefe6806e546683cc9e5b6314c14b2',
          'compat evidence analysis identity', r and r['evidence']['analysis'])
    out_nfc = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'nfc', '--query', 'abc'], 'nfc abc query runs', [])
    ids_nfc = [x['row']['id'] for x in (out_nfc or {}).get('results', [])]
    check(1 not in ids_nfc and 11 not in ids_nfc, 'NFC does not width fold (no 1/11 for abc)', ids_nfc)

    # Fixed example 2: e + U+0301 query é under nfc maps [0,3).
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'nfc', '--query', 'é'], 'nfc é finds composed row', [2])
    r = result(out, 2)
    check(r is not None and (0, 3, 'term_any') in ranges(r), 'nfc é range [0,3)', r and ranges(r))
    check(r is not None and r['evidence']['analysis']['id'] == 'holo.analysis.v1:nfc' and
          r['evidence']['analysis']['digest'] == 'sha256:6091a86360f14d93082a799834685bab4e1b488868e586565a867429c99d7970',
          'nfc evidence analysis identity', r and r['evidence']['analysis'])
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'nfc', '--query', 'café'], 'nfc exact café finds row 7', [7])
    r = result(out, 7)
    check(r is not None and (0, 5, 'term_any') in ranges(r), 'nfc café range [0,5)', r and ranges(r))
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'nfc', '--query', 'CAFÉ'], 'nfc case-sensitive CAFÉ', [])
    check(7 not in [x['row']['id'] for x in (out or {}).get('results', [])], 'NFC keeps case (CAFÉ does not match café)')

    # Fixed example 3/4: Straße/STRASSE and ﬁ/fi under compat only.
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'compat', '--query', 'STRASSE'], 'compat STRASSE finds Straße', [3])
    r = result(out, 3)
    check(r is not None and (0, 7, 'term_any') in ranges(r) and r['row']['body'] == 'Straße', 'Straße original preserved + range [0,7)', r and ranges(r))
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'nfc', '--query', 'STRASSE'], 'nfc STRASSE should not match Straße', [])
    check(3 not in [x['row']['id'] for x in (out or {}).get('results', [])], 'NFC does not full casefold Straße')
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'compat', '--query', 'fi'], 'compat fi finds ligature', [4])
    r = result(out, 4)
    check(r is not None and (0, 3, 'term_any') in ranges(r), 'ﬁ→fi maps [0,3)', r and ranges(r))

    # Halfwidth voiced kana and fullwidth space (compat only for kana folding).
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'compat', '--query', 'ガ'], 'compat ガ finds halfwidth row', [5])
    r = result(out, 5)
    check(r is not None and (0, 6, 'term_any') in ranges(r), 'halfwidth ガ maps [0,6)', r and ranges(r))
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'nfc', '--query', 'ガ'], 'nfc ガ should not match halfwidth row', [])
    check(5 not in [x['row']['id'] for x in (out or {}).get('results', [])], 'NFC does not fold halfwidth kana')
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'compat', '--query', 'B'], 'compat B finds fullwidth space row', [6])
    r = result(out, 6)
    check(r is not None and (6, 9, 'term_any') in ranges(r), 'fullwidth space row B maps [6,9)', r and ranges(r))

    # casefold expansion original spelling and full-token (no substring) behaviour
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'compat', '--query', 'ss'], 'compat ss finds ẞ row', [14])
    r = result(out, 14)
    check(r is not None and r['row']['body'] == 'ẞ' and (0, 3, 'term_any') in ranges(r), 'ẞ→ss keeps original + [0,3)', r and ranges(r))
    out = ok_search(['--table', 'docs', '--column', 'body', '--profile', 'compat', '--query', 's'], 'compat s should not match ẞ token ss', [])
    check(14 not in [x['row']['id'] for x in (out or {}).get('results', [])], 'new profiles compare complete token (s does not match ss)')

    # SQL display/count share profile and original-byte mapping.
    row = q("SELECT id, HIGHLIGHT(body,'abc') AS h, PHRASE_COUNT(body,'abc') AS n, SNIPPET(body,'abc',1) AS s FROM docs WHERE id = 1", 'compat')
    check(row == [{'id': 1, 'h': '甲[ＡＢＣ]乙', 'n': 1, 's': '甲[ＡＢＣ]乙'}], 'SQL compat HIGHLIGHT/PHRASE_COUNT/SNIPPET preserve original', row)
    row = q("SELECT SNIPPET('ẞ','ss',1) AS s, HIGHLIGHT('ẞ','s') AS h FROM docs WHERE id = 1", 'compat')
    check(row == [{'s': '[ẞ]', 'h': 'ẞ'}], 'SQL compat SNIPPET/HIGHLIGHT for ẞ expansion', row)
    row = q("SELECT id FROM docs WHERE PHRASE(body,'abc') ORDER BY id", 'compat')
    check([x['id'] for x in row] == [1, 11], 'SQL compat PHRASE abc ids', row)
    row = q("SELECT id FROM docs WHERE PHRASE(body,'abc') ORDER BY id", 'original')
    check(row == [], 'SQL original PHRASE abc still no width folding', row)
    row = q("SELECT id FROM docs WHERE PHRASE(body,'é') ORDER BY id", 'nfc')
    check([x['id'] for x in row] == [2], 'SQL nfc PHRASE é ids', row)
    row = q("SELECT id FROM docs WHERE PHRASE(body,'STRASSE') ORDER BY id", 'compat')
    check([x['id'] for x in row] == [3], 'SQL compat PHRASE STRASSE ids', row)

    # BM25 and EXPLAIN under profile, and htxt1-index skip marker.
    p = sql("EXPLAIN SELECT id, BM25(body,'abc') AS score FROM docs", 'compat')
    try:
        ex = json.loads(p.stdout.decode('utf-8'))
        check(p.returncode == 0 and ex.get('analysis_id') == 'holo.analysis.v1:compat' and
              ex.get('analysis_digest') == 'sha256:e9a40dfdcdec93476c9b5afcf32f9c31c3eefe6806e546683cc9e5b6314c14b2' and
              'analysis profile mismatch' in ex.get('plan', ''), 'SQL compat EXPLAIN analysis identity + htxt1 skip', ex)
    except Exception as exc:
        check(False, 'SQL compat EXPLAIN analysis identity + htxt1 skip', repr(exc) + ' ' + p.stderr[:200].decode('utf-8', 'replace'))
    rows_bm = q("SELECT id, BM25(body,'abc') AS score FROM docs WHERE PHRASE(body,'abc') ORDER BY id", 'compat')
    check([x['id'] for x in rows_bm] == [1, 11] and all(x['score'] > 0 for x in rows_bm), 'SQL compat BM25 candidates only abc rows', rows_bm)
    row = q("SELECT id, BM25(body,'STRASSE') AS score FROM docs WHERE PHRASE(body,'STRASSE') ORDER BY id", 'compat')
    check([x['id'] for x in row] == [3] and row[0]['score'] > 0, 'SQL compat BM25 Straße', row)

    print('query_text_analysis_smoke: %s - %d checks, %d failed' % ('PASS' if failed == 0 else 'FAIL', checks, failed))
    if '--keep' not in sys.argv:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if failed == 0 else 1)

if __name__ == '__main__':
    main()
