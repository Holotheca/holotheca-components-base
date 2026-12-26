#!/usr/bin/env python3
"""T07 synonym expansion consumer test (search synonyms CLI)."""
import json, os, subprocess, sys, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from query_bm25_smoke import build

def main():
    exe, dict_path = sys.argv[1], os.path.abspath(sys.argv[2])
    tmp = tempfile.mkdtemp(prefix='holo-t07-')
    bundle = os.path.join(tmp, 'syn.holobundle')
    rows = [(1, '计算机'), (2, '电脑'), (3, '轿车'), (4, '汽车'), (5, '自己'), (6, '甲'), (7, '乙'),
            (8, '人工智能'), (9, 'AI'), (10, '微机'), (11, 'AI 发展'), (12, '甲 乙')]
    build(bundle, [('docs', [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)], rows)])
    failed = 0; checks = 0
    def check(cond, label, detail=''):
        nonlocal failed, checks
        checks += 1
        if not cond:
            failed += 1; print('FAIL', label, str(detail)[:600])
    def run(q, extra=None, rc=0):
        args = [exe, 'search', 'synonyms', bundle, '--table', 'docs', '--column', 'body', '--query', q, '--dict', dict_path] + (extra or [])
        p = subprocess.run(args, capture_output=True)
        if p.returncode != rc:
            raise RuntimeError('rc=%d want %d args=%r err=%s' % (p.returncode, rc, args[-6:], p.stderr.decode('utf-8', 'replace')[:400]))
        return p, (json.loads(p.stdout.decode('utf-8')) if rc == 0 else None)
    def ids(out): return [r['row_index'] + 1 for r in out['results']]
    p, out = run('计算机')
    check(ids(out)[0] == 1 and set(ids(out)) == {1, 2, 10}, '双向 计算机 expands to 电脑/微机; exact first', ids(out))
    r2 = [r for r in out['results'] if r['row_index'] == 1][0]
    g = r2['groups'][0]
    check(r2['exact_match'] is False and g['matched_term'] == '电脑' and g['matched_original'] is False and
          g['weight'] == 1.0 and 'SY-EQ-001' in g['rule_ids'] and 'SY-EQ-002' in g['rule_ids'] and g['reason'] == 'synonym',
          '电脑 hit identifies original 计算机, rule ids and weight', r2)
    _, out = run('电脑')
    check(set(ids(out)) == {1, 2} and ids(out)[0] == 2, '电脑 expands bidirectionally to 计算机; exact 电脑 first', ids(out))
    r1 = [r for r in out['results'] if r['row_index'] == 0][0]
    check(r1['exact_match'] is False and r1['groups'][0]['matched_term'] == '计算机', 'original 计算机 reached from synonym query 电脑', r1['groups'])
    _, out = run('轿车', ['--all-terms'])
    check(ids(out) == [3], 'forward vehicle rule inactive in default domain * (char AND, no synonym)', ids(out))
    _, out = run('轿车', ['--domain', 'vehicle', '--all-terms'])
    check(set(ids(out)) == {3, 4} and ids(out)[0] == 3, 'vehicle domain 轿车 -> 汽车', ids(out))
    r4 = [r for r in out['results'] if r['row_index'] == 3][0]
    check(r4['groups'][0]['rule_ids'] == ['SY-VEH-001'] and r4['groups'][0]['weight'] == 0.8, 'vehicle rule id/weight', r4['groups'])
    _, out = run('汽车', ['--domain', 'vehicle', '--all-terms'])
    check(set(ids(out)) == {3, 4} and ids(out)[0] == 4, 'vehicle domain 汽车 -> 轿车 via forward rule', ids(out))
    _, out = run('计算机', ['--domain', 'commercial'])
    r2 = [r for r in out['results'] if r['row_index'] == 1][0]
    check('SY-COM-001' in r2['groups'][0]['rule_ids'] and r2['groups'][0]['weight'] == 1.0,
          'commercial domain path merged; best weight kept', r2['groups'])
    _, out = run('自己')
    check(ids(out) == [5] and len(out['results'][0]['groups']) == 1 and out['results'][0]['exact_match'] is True,
          'self-reference dropped; exact hit only', out['results'])
    _, out = run('甲')
    check(set(ids(out)) == {6, 7, 12} and ids(out)[0] == 6, 'cycle fixture expands one layer 甲 -> 乙 only', ids(out))
    p, out = run('甲 乙', ['--all-terms'])
    check(ids(out) == [12], 'original terms 甲+乙 not duplicated/re-expanded; AND finds only doc with both', ids(out))
    p = subprocess.run([exe, 'search', 'synonyms', bundle, '--table', 'docs', '--column', 'body', '--query', '计算机', '--dict', dict_path, '--max-expansions', '1'], capture_output=True)
    check(p.returncode == 1 and b'expansion limit exceeded' in p.stderr, 'per-term expansion cap rejects overflow', p.stderr[:250])
    p = subprocess.run([exe, 'search', 'synonyms', bundle, '--table', 'docs', '--column', 'body', '--query', '计算机', '--dict', dict_path, '--max-total', '1'], capture_output=True)
    check(p.returncode == 1 and b'expansion limit exceeded' in p.stderr, 'total expansion cap rejects overflow', p.stderr[:250])
    _, out = run('人工智能')
    check(ids(out)[0] == 8 and 9 in ids(out), 'phrase rule 人工智能 -> AI preserves exact first', ids(out))
    r9 = [r for r in out['results'] if r['row_index'] == 8][0]
    check(r9['exact_match'] is False and r9['groups'][0]['matched_term'] == 'AI' and r9['groups'][0]['rule_ids'] == ['SY-PHRASE-001'],
          'phrase synonym detail/rule id', r9['groups'])
    p, _ = run('人工智能 发展', rc=1)
    check(b'unsupported mixed phrase/synonym combination' in p.stderr, 'mixed phrase combination rejected explicitly', p.stderr[:250])
    p, _ = run('NOT 计算机', rc=1)
    check(b'negation/boolean combinations' in p.stderr, 'negation rejected explicitly', p.stderr[:250])
    p = subprocess.run([exe, 'search', 'synonyms', bundle, '--table', 'docs', '--column', 'body', '--query', '计算机', '--dict', os.path.join(tmp, 'missing.tsv')], capture_output=True)
    check(p.returncode == 1 and b'synonym resource unavailable' in p.stderr, 'missing synonym resource fails explicitly', p.stderr[:250])
    print('query_synonyms_smoke: %s - %d checks, %d failed' % ('PASS' if failed == 0 else 'FAIL', checks, failed))
    if '--keep' not in sys.argv:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if failed == 0 else 1)

if __name__ == '__main__':
    main()
