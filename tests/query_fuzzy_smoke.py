#!/usr/bin/env python3
"""T05 consumer test: LEVENSHTEIN scalar, --fuzzy 0|1|2 retrieval,
T03 manual-token word-level fuzzy and 1000 fixed-seed reference comparisons.

Usage: python -B query_fuzzy_smoke.py <holotheca.exe> <t03-token-host.exe> <fixture_root>
<fixture_root> is the `tests/fixtures` directory.
"""
import json, os, random, shutil, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from query_bm25_smoke import build

def ref_lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

def main():
    exe, host, fx = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3])
    tmp = tempfile.mkdtemp(prefix='holo-t05-')
    bundle = os.path.join(tmp, 'fuzzy.holobundle')
    rows = [(1, 'kitten'), (2, 'sitting'), (3, 'kittens'), (4, 'ab'), (5, 'ba'),
            (6, '书'), (7, '書'), (8, '😀'), (9, 'hello'), (10, '北京'),
            (11, 'kittun'), (12, 'kittin')]
    cols = [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)]
    build(bundle, [('docs', cols, rows)])
    failed = 0; checks = 0
    def check(cond, label, detail=''):
        nonlocal failed, checks
        checks += 1
        if not cond:
            failed += 1
            print('FAIL', label, str(detail)[:500])
    def cli(args, rc=0):
        p = subprocess.run([exe] + args, capture_output=True)
        if p.returncode != rc:
            raise RuntimeError('rc=%d want %d args=%r err=%s' % (p.returncode, rc, args[:6], p.stderr.decode('utf-8', 'replace')[:300]))
        return p
    def sql_scalar(expr, profile=None):
        args = ['sql', bundle, 'SELECT ' + expr + ' AS d FROM docs LIMIT 1']
        if profile: args += ['--text-profile', profile]
        p = cli(args)
        out = json.loads(p.stdout.decode('utf-8'))
        return out[0]['d']
    def search(query, fuzzy, extra=None):
        args = ['search', 'text', bundle, '--table', 'docs', '--column', 'body', '--query', query,
                '--rank', 'bm25', '--top', '30', '--evidence']
        if fuzzy is not None: args += ['--fuzzy', str(fuzzy)]
        args += extra or []
        p = cli(args)
        return json.loads(p.stdout.decode('utf-8'))
    # 1. Scalar Levenshtein acceptance values.
    for a, b, want in [('kitten', 'sitting', 3), ('ab', 'ba', 2), ('书', '書', 1), ('😀', '', 1), ('', '', 0)]:
        got = sql_scalar("LEVENSHTEIN('%s','%s')" % (a, b))
        check(got == want, 'LEVENSHTEIN %s/%s = %d' % (a, b, want), got)
    # NULL propagation and NFC equality of decomposed vs precomposed marks.
    check(sql_scalar("LEVENSHTEIN(NULL,'a')") is None, 'LEVENSHTEIN NULL propagates')
    got = sql_scalar("LEVENSHTEIN('e\u0301','\u00e9')")
    check(got == 2, 'un-normalized e-acute distance 2', got)
    got = sql_scalar("LEVENSHTEIN('e\u0301','\u00e9')", profile='nfc')
    check(got == 0, 'NFC profile makes e-acute distance 0', got)
    # non-TEXT rejected
    p = cli(['sql', bundle, "SELECT LEVENSHTEIN(1,'a') AS d FROM docs LIMIT 1"], rc=1)
    check(p.returncode == 1 and p.stdout == b'', 'LEVENSHTEIN rejects non-TEXT')
    # over length budget rejected explicitly
    long_a = 'a' * 4097
    p = cli(['sql', bundle, "SELECT LEVENSHTEIN('%s','a') AS d FROM docs LIMIT 1" % long_a], rc=1)
    check(b'length budget' in p.stderr, 'LEVENSHTEIN rejects over-budget input', p.stderr[:200])

    # 2. --fuzzy threshold 0,1,2 candidate behaviour and ordering.
    out = search('ab', 0)
    check([r['row']['id'] for r in out['results']] == [4], 'fuzzy 0 query ab -> exact row 4 only',
          [r['row']['id'] for r in out['results']])
    out = search('ab', 1)
    check([r['row']['id'] for r in out['results']] == [4], 'fuzzy 1 query ab -> row 4 (ba distance 2 excluded)',
          [r['row']['id'] for r in out['results']])
    out = search('ab', 2)
    check(sorted(r['row']['id'] for r in out['results']) == [4, 5, 6, 7, 8, 10], 'fuzzy 2 query ab -> ab, ba and single-CJK tokens at distance 2',
          [r['row']['id'] for r in out['results']])
    out = search('书', 0)
    check([r['row']['id'] for r in out['results']] == [6], 'fuzzy 0 书 exact only', [r['row']['id'] for r in out['results']])
    out = search('书', 1)
    ids = sorted(r['row']['id'] for r in out['results'])
    check(6 in ids and 7 in ids and 8 in ids and 10 in ids, 'fuzzy 1 书 includes 書 and other single-code-point tokens at distance 1', ids)
    r7 = [r for r in out['results'] if r['row']['id'] == 7][0]
    check(r7['row']['body'] == '書' and r7['evidence']['matched_ranges'] and
          r7['evidence']['matched_ranges'][0]['byte_start'] == 0 and r7['evidence']['matched_ranges'][0]['byte_end'] == 3 and
          r7['evidence']['matched_ranges'][0]['hit_kind'] == 'fuzzy',
          'fuzzy evidence original bytes [0,3) hit_kind fuzzy', r7.get('evidence', {}).get('matched_ranges'))
    out = search('kitten', 1)
    got_ids = [r['row']['id'] for r in out['results']]
    check(got_ids == [1, 3, 11, 12], 'fuzzy 1 kitten ordering exact, distance, BM25, pk', got_ids)
    out = search('kitten', 2)
    got_ids = [r['row']['id'] for r in out['results']]
    check(got_ids == [1, 3, 11, 12], 'fuzzy 2 kitten excludes sitting (distance 3)', got_ids)
    out = search('北京', 1)
    check(any(r['row']['id'] == 10 for r in out['results']), 'char-mode multi-char query tokenized as declared char units', [r['row']['id'] for r in out['results']])
    # invalid threshold usage rejected
    p = cli(['search', 'text', bundle, '--table', 'docs', '--column', 'body', '--query', 'ab', '--rank', 'bm25', '--fuzzy', '3'], rc=2)
    check(b'E_USAGE' in p.stderr, '--fuzzy 3 rejected as usage', p.stderr[:160])

    # 3. T03 manual-token word mode: full-term fuzzy, not whole-document comparison.
    t03_bundle = os.path.join(tmp, 't03.holobundle')
    build(t03_bundle, [('docs', cols, [(1, '南京市长江大桥')])])
    def host_sql(sql, tfile, qfile):
        sf = os.path.join(tmp, 'q.sql'); open(sf, 'w', encoding='utf-8', newline='').write(sql)
        p = subprocess.run([host, '--bundle', t03_bundle, '--mode', 'word', '--sql-file', sf,
                            '--tokens', tfile, '--query-tokens', qfile], capture_output=True)
        if p.returncode != 0:
            raise RuntimeError('t03 host failed: ' + p.stderr.decode('utf-8', 'replace')[:300])
        return json.loads(p.stdout.decode('utf-8'))
    alpha = os.path.join(fx, 'token-alpha.json'); beta = os.path.join(fx, 'token-beta.json')
    aq = os.path.join(fx, 't03', 'query-alpha.json'); bq = os.path.join(fx, 't03', 'query-beta.json')
    got = host_sql("SELECT id, FUZZY_DISTANCE(body,'市长',2) AS d FROM docs WHERE id=1 AND MATCH_FUZZY(body,'市长',2)", alpha, aq)
    check(got == [], 'word alpha 南京市 vs 市长 is distance 3, beyond threshold 2', got)
    got = host_sql("SELECT id FROM docs WHERE id=1 AND MATCH_FUZZY(body,'市长',1)", alpha, aq)
    check(got == [], 'word alpha threshold 1 市长 empty (distance 2)', got)
    got = host_sql("SELECT id, FUZZY_DISTANCE(body,'市长',0) AS d FROM docs WHERE id=1 AND MATCH_FUZZY(body,'市长',0)", beta, bq)
    check(got == [{'id': 1, 'd': 0}], 'word beta 市长 exact word distance 0', got)
    beta_fuzzy = os.path.join(fx, 't05', 'query-beta-fuzzy.json')
    got = host_sql("SELECT id, FUZZY_DISTANCE(body,'市長',1) AS d FROM docs WHERE id=1 AND MATCH_FUZZY(body,'市長',1)", beta, beta_fuzzy)
    check(got == [{'id': 1, 'd': 1}], 'word beta fuzzy 市長 vs 市长 full-term distance 1', got)

    # 4. 1000 fixed-seed short-string comparisons against Python reference.
    rng = random.Random(20261223)
    alphabet = ['a', 'b', 'c', 'd', 'e', '书', '😀']
    pairs = []
    for i in range(1000):
        a = ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 8)))
        b = ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 8)))
        pairs.append((i, a, b))
    pb = os.path.join(tmp, 'pairs.holobundle')
    build(pb, [('pairs', [('id', 'INTEGER', True, True), ('a', 'TEXT', False, False), ('b', 'TEXT', False, False)], pairs)])
    p = cli(['sql', pb, 'SELECT id, LEVENSHTEIN(a,b) AS d FROM pairs'])
    out = json.loads(p.stdout.decode('utf-8'))
    bad = 0
    for (i, a, b), row in zip(pairs, out):
        if row['d'] != ref_lev(a, b) or row['id'] != i:
            bad += 1
            if bad <= 3: print('FAIL random pair', i, a, b, row, ref_lev(a, b))
    check(len(out) == 1000 and bad == 0, '1000 fixed-seed scalar LEVENSHTEIN comparisons', (len(out), bad))

    print('query_fuzzy_smoke: %s - %d checks, %d failed' % ('PASS' if failed == 0 else 'FAIL', checks, failed))
    if '--keep' not in sys.argv:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if failed == 0 else 1)

if __name__ == '__main__':
    main()
