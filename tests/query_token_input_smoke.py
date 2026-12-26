#!/usr/bin/env python3
"""T03 consumer test: injected holo.tokens.v1 fixtures through the test-only
t03-token-host.  Default (char) path needs no provider; explicit word mode
without a provider must be a capability error, never a fallback.

Usage: python -B query_token_input_smoke.py <t03-token-host.exe> <fixture_root>
<fixture_root> is the `tests/fixtures` directory (contains
token-alpha.json, token-beta.json and t03/).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from query_bm25_smoke import build

def main():
    host = sys.argv[1]
    fx = os.path.abspath(sys.argv[2])
    t03 = os.path.join(fx, 't03')
    tmp = tempfile.mkdtemp(prefix='holo-t03-')
    bundle = os.path.join(tmp, 't03.holobundle')
    edge_bundle = os.path.join(tmp, 'edge.holobundle')
    empty_bundle = os.path.join(tmp, 'empty.holobundle')
    longword = '超长词测试超长词测试'
    edge_text = 'A1中\nB\x00B' + longword
    cols = [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)]
    build(bundle, [('docs', cols, [(1, '南京市长江大桥')])])
    build(edge_bundle, [('docs', cols, [(1, edge_text)])])
    build(empty_bundle, [('docs', cols, [(1, 'ab')])])
    failed = 0; checks = 0
    def check(cond, label, detail=''):
        nonlocal failed, checks
        checks += 1
        if not cond:
            failed += 1
            print('FAIL', label, str(detail)[:500])
    def run_host(args):
        return subprocess.run([host] + args, capture_output=True)
    def q(sql, mode='char', tokens=None, query_tokens=None, evidence=False, expect_rc=0, bd=None):
        sqlfile = os.path.join(tmp, 'query.sql')
        with open(sqlfile, 'w', encoding='utf-8', newline='') as f:
            f.write(sql)
        args = ['--bundle', bd or bundle, '--mode', mode, '--sql-file', sqlfile]
        for f in (tokens or []): args += ['--tokens', f]
        for f in (query_tokens or []): args += ['--query-tokens', f]
        if evidence: args += ['--evidence']
        p = run_host(args)
        if p.returncode != expect_rc:
            raise RuntimeError('host rc=%d expected %d: %s :: %s' % (p.returncode, expect_rc, ' '.join(args), p.stderr.decode('utf-8', 'replace')[:400]))
        if expect_rc != 0:
            return None
        txt = p.stdout.decode('utf-8')
        return json.loads(txt)

    # 1. Fixture validation (valid and all invalid counterexamples).
    valid_files = [os.path.join(fx, 'token-alpha.json'), os.path.join(fx, 'token-beta.json'),
                   os.path.join(t03, 'token-edge.json'), os.path.join(t03, 'token-emptyseg.json'),
                   os.path.join(t03, 'query-alpha.json'), os.path.join(t03, 'query-beta.json')]
    for f in valid_files:
        p = run_host(['--validate', f])
        check(p.returncode == 0 and p.stdout.strip() == b'OK', 'validate valid ' + os.path.basename(f), p.stderr[:200])
    invalid = ['token-invalid-overlap.json', 'token-invalid-gap.json', 'token-invalid-split-utf8.json',
               'token-invalid-segment.json', 'token-invalid-position.json', 'token-invalid-config.json',
               'token-invalid-backwards.json']
    for name in invalid:
        p = run_host(['--validate', os.path.join(fx, name)])
        check(p.returncode == 1 and b'INVALID' in p.stderr, 'reject invalid ' + name,
              (p.returncode, p.stderr[:180]))
    # 2. Cross-config fixtures must be rejected (no config reuse).
    sqlfile = os.path.join(tmp, 'mismatch.sql')
    open(sqlfile, 'w', encoding='utf-8', newline='').write("SELECT id FROM docs WHERE PHRASE(body,'市长')")
    p = run_host(['--bundle', bundle, '--mode', 'word', '--sql-file', sqlfile,
                  '--tokens', os.path.join(fx, 'token-alpha.json'),
                  '--query-tokens', os.path.join(t03, 'query-beta.json')])
    check(p.returncode == 1 and b'config mismatch' in p.stderr, 'reject mismatched token fixture config',
          (p.returncode, p.stderr[:200]))

    alpha_doc = os.path.join(fx, 'token-alpha.json'); beta_doc = os.path.join(fx, 'token-beta.json')
    alpha_q = os.path.join(t03, 'query-alpha.json'); beta_q = os.path.join(t03, 'query-beta.json')
    pragma_sql = "SELECT id FROM docs WHERE id=1 AND PHRASE(body,'市长') ORDER BY id"

    # 3. Default by-char path: phrase 市长 hits 南京市长江大桥 without any provider.
    got = q(pragma_sql, mode='char')
    check([x['id'] for x in got] == [1], 'char baseline PHRASE 市长 hits row 1', got)
    got = q("SELECT HIGHLIGHT(body,'市长') AS h, PHRASE_COUNT(body,'市长') AS n FROM docs WHERE id=1", mode='char')
    check(got == [{'h': '南京[市长]江大桥', 'n': 1}], 'char baseline highlight/count', got)

    # 4. Word alpha: 市长 query token does not match 南京市/长江大桥.
    got = q(pragma_sql, mode='word', tokens=[alpha_doc], query_tokens=[alpha_q])
    check(got == [], 'word alpha PHRASE 市长 empty', got)
    got = q("SELECT id FROM docs WHERE id=1 AND MATCH(body,'市长') ORDER BY id", mode='word', tokens=[alpha_doc], query_tokens=[alpha_q])
    check(got == [], 'word alpha MATCH 市长 empty', got)

    # 5. Word beta: 市长 is a document token; phrase/MATCH hit with original [6,12).
    got = q(pragma_sql, mode='word', tokens=[beta_doc], query_tokens=[beta_q])
    check([x['id'] for x in got] == [1], 'word beta PHRASE 市长 hits row 1', got)
    got = q("SELECT id FROM docs WHERE id=1 AND MATCH(body,'市长') ORDER BY id", mode='word', tokens=[beta_doc], query_tokens=[beta_q])
    check([x['id'] for x in got] == [1], 'word beta MATCH 市长 hits row 1', got)
    got = q("SELECT id, BM25(body,'市长') AS score FROM docs WHERE id=1 AND PHRASE(body,'市长') ORDER BY id",
            mode='word', tokens=[beta_doc], query_tokens=[beta_q])
    check(len(got) == 1 and got[0]['id'] == 1 and got[0]['score'] > 0, 'word beta BM25 scores row 1', got)
    got = q("SELECT id, BM25(body,'市长') AS score FROM docs WHERE id=1 AND PHRASE(body,'市长') ORDER BY id",
            mode='word', tokens=[alpha_doc], query_tokens=[alpha_q])
    check(got == [], 'word alpha BM25 returns empty', got)
    got = q("SELECT HIGHLIGHT(body,'市长') AS h, PHRASE_COUNT(body,'市长') AS n, SNIPPET(body,'市长',1) AS s FROM docs WHERE id=1",
            mode='word', tokens=[beta_doc], query_tokens=[beta_q])
    check(got == [{'h': '南京[市长]江大桥', 'n': 1, 's': '…京[市长]江…'}], 'word beta highlight/count/snippet', got)

    # 6. Evidence v2 with injected tokens: original bytes [6,12), phrase hit kind,
    #    config identity from provider fixtures.
    beta_cfg = json.load(open(beta_doc, encoding='utf-8'))['analysis_config']
    got = q("SELECT id FROM docs WHERE id=1 AND PHRASE(body,'市长')", mode='word', tokens=[beta_doc], query_tokens=[beta_q], evidence=True)
    try:
        r = got[0]; ev = r['evidence']
        check(r['row']['id'] == 1 and ev['kind'] == 'holo.query.evidence.v2' and
              ev['matched_ranges'] == [{'column':'body','byte_start':6,'byte_end':12,'unit':'utf8_bytes','hit_kind':'phrase'}] and
              ev['hit_kinds'] == ['phrase'] and ev['analysis']['profile'] == 'tokens' and
              ev['analysis']['id'] == beta_cfg['id'] and ev['analysis']['digest'] == beta_cfg['digest'],
              'word beta evidence v2 original range + config identity', got)
    except Exception as exc:
        check(False, 'word beta evidence v2 original range + config identity', repr(exc) + ' ' + str(got)[:300])

    # 7. Missing provider: explicit word mode must be capability unavailable, not char fallback.
    sqlfile = os.path.join(tmp, 'missing.sql')
    open(sqlfile, 'w', encoding='utf-8', newline='').write(pragma_sql)
    p = run_host(['--bundle', bundle, '--mode', 'word', '--sql-file', sqlfile])
    check(p.returncode == 3 and b'E_CAPABILITY_UNAVAILABLE' in p.stderr and b'token provider unavailable' in p.stderr and p.stdout == b'',
          'explicit word mode without provider is unavailable', (p.returncode, p.stdout[:120], p.stderr[:200]))
    # char mode remains available with the same statement
    got = q(pragma_sql, mode='char')
    check([x['id'] for x in got] == [1], 'char mode still works without provider')

    # 8. Edge streams: mixed digits, newline/NUL/repeated B, empty segment, long token >15 bytes.
    edge_doc = os.path.join(t03, 'token-edge.json')
    edge_long = os.path.join(t03, 'query-edge-long.json')
    edge_wrong = os.path.join(t03, 'query-edge-long-wrong.json')
    edge_short = os.path.join(t03, 'query-edge-short.json')
    edge_mixed = os.path.join(t03, 'query-edge-mixed.json')
    got = q("SELECT id FROM docs WHERE id=1 AND MATCH(body,'%s')" % longword, mode='word', tokens=[edge_doc], query_tokens=[edge_long], bd=edge_bundle)
    check([x['id'] for x in got] == [1], 'edge long token exact match', got)
    wrong = '超长词测试' + '错误错误错误错误错误'
    got = q("SELECT id FROM docs WHERE id=1 AND MATCH(body,'%s')" % wrong, mode='word', tokens=[edge_doc], query_tokens=[edge_wrong], bd=edge_bundle)
    check(got == [], 'edge long token 15-byte prefix with different tail must not match', got)
    got = q("SELECT id FROM docs WHERE id=1 AND MATCH(body,'超长词测试')", mode='word', tokens=[edge_doc], query_tokens=[edge_short], bd=edge_bundle)
    check(got == [], 'edge 15-byte prefix alone must not match long token', got)
    got = q("SELECT id FROM docs WHERE id=1 AND MATCH(body,'A1')", mode='word', tokens=[edge_doc], query_tokens=[edge_mixed], bd=edge_bundle)
    check([x['id'] for x in got] == [1], 'edge mixed digit token A1 matches', got)
    empty_doc = os.path.join(t03, 'token-emptyseg.json'); empty_q = os.path.join(t03, 'query-emptyseg.json')
    got = q("SELECT id FROM docs WHERE id=1 AND MATCH(body,'ab')", mode='word', tokens=[empty_doc], query_tokens=[empty_q], bd=empty_bundle)
    check([x['id'] for x in got] == [1], 'edge empty first segment + ab token', got)

    print('query_token_input_smoke: %s - %d checks, %d failed' % ('PASS' if failed == 0 else 'FAIL', checks, failed))
    if '--keep' not in sys.argv:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if failed == 0 else 1)

if __name__ == '__main__':
    main()
