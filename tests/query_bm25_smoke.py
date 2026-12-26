#!/usr/bin/env python3
"""T01 black-box BM25 + `search text` regression for the unified query engine.

Usage: python -B query_bm25_smoke.py <holotheca.exe> [--keep]
Independent reference: Python formula in this file; scores must match within
1e-9.  Failing checks are printed and counted; exit 0 only when all pass.
"""
import hashlib
import json
import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib


def u32(v): return struct.pack('<I', v)
def u64(v): return struct.pack('<Q', v)


def enc(v):
    if v is None: return b'\x00'
    if isinstance(v, int): return b'\x01' + struct.pack('<q', v)
    if isinstance(v, float): return b'\x02' + struct.pack('<d', v)
    if isinstance(v, str):
        b = v.encode('utf-8'); return b'\x03' + u32(len(b)) + b
    raise TypeError(type(v))


def build(path, tables):
    try:
        import compression.zstd as zstd
    except Exception:
        zstd = None
    logical = bytearray(b'\x00')
    cats = []
    for name, cols, rows in tables:
        data_off = len(logical); recs = []
        for r in rows:
            assert len(r) == len(cols)
            recs.append(u32(len(cols)) + b''.join(enc(v) for v in r))
        offs = [0]
        for rec in recs:
            logical += rec; offs.append(len(logical) - data_off)
        data_len = len(logical) - data_off
        dir_off = len(logical)
        for o in offs: logical += u64(o)
        cats.append({"name": name, "origin": "primary:synthetic.sqlite",
                     "columns": [{"name": c[0], "type": c[1], "not_null": bool(c[2]), "primary_key": bool(c[3])} for c in cols],
                     "row_count": len(rows), "data_offset": data_off,
                     "data_length": data_len, "dir_offset": dir_off})
    catalog = {"format": "holo.bundle", "version": 1, "package_id": "t01-bm25-fixture",
               "block_size": 65536, "source": {"path": "synthetic", "bytes": 1, "sha256": "0" * 64},
               "corpora": [], "tables": cats, "attachments": [], "native_indexes": []}
    cat = json.dumps(catalog, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    blocks = []
    for i in range(0, len(logical), 65536):
        raw = bytes(logical[i:i + 65536]); stored = raw; codec = 0
        if zstd is not None:
            comp = zstd.compress(raw, 3)
            if len(comp) < len(raw): stored = comp; codec = 1
        blocks.append(b'HBLK1\0\0\0' + bytes([codec, 0, 0, 0]) + u32(len(raw)) + u32(len(stored)) +
                      u32(zlib.crc32(raw) & 0xffffffff) + stored)
    pos = 4096; bt = []
    for b in blocks: bt.append(pos); pos += len(b)
    bt_off = pos; bt_data = b''.join(u64(o) for o in bt)
    cat_off = bt_off + len(bt_data); size = cat_off + len(cat) + 64
    sha = hashlib.sha256(cat).digest()
    h = bytearray(4096); h[0:8] = b'HOLOBN1\0'
    h[8:12] = u32(1); h[12:16] = u32(4096); h[16:20] = u32(0); h[20:24] = u32(65536)
    h[24:32] = u64(size); h[32:40] = u64(4096); h[40:48] = u64(len(blocks))
    h[48:56] = u64(bt_off); h[56:64] = u64(cat_off); h[64:72] = u64(len(cat)); h[72:104] = sha
    h[104:136] = hashlib.sha256(bytes(h[0:104])).digest()
    footer = b'HOLOEND1' + u64(size) + u64(cat_off) + u64(len(cat)) + sha
    with open(path, 'wb') as f:
        f.write(h)
        for b in blocks: f.write(b)
        f.write(bt_data); f.write(cat); f.write(footer)


# ---- independent Python reference (htxt1 tokens, BM25 formula) -------------
def ref_tokens(text):
    # ASCII alnum runs lower-cased, cut to 15 bytes; every other byte is a separator.
    out = []; i = 0; b = text.encode('utf-8')
    while i < len(b):
        c = b[i]
        if c < 0x80 and (48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122):
            j = i
            while j < len(b) and (48 <= b[j] <= 57 or 65 <= b[j] <= 90 or 97 <= b[j] <= 122): j += 1
            out.append(bytes(x + 32 if 65 <= x <= 90 else x for x in b[i:j])[:15]); i = j
        else:
            i += 1
    return out


def ref_bm25(rows, query, k1=1.2, b=0.75):
    """rows: list of (id, body or None).  Returns {id: score} for all non-NULL rows."""
    q = []
    for t in ref_tokens(query):
        if t not in q: q.append(t)
    docs = []
    for rid, body in rows:
        if body is None: continue
        toks = ref_tokens(body)
        docs.append((rid, toks))
    N = len(docs); avg = (sum(len(t) for _, t in docs) / N) if N else 0.0
    df = {t: sum(1 for _, toks in docs if t in toks) for t in q}
    out = {}
    for rid, toks in docs:
        dl = len(toks); score = 0.0
        for t in q:
            tf = toks.count(t)
            if tf == 0 or df[t] == 0 or avg == 0: continue
            idf = math.log(1 + (N - df[t] + 0.5) / (df[t] + 0.5))
            weight = tf * (k1 + 1) / (tf + k1 * (1 - b + b * dl / avg))
            score += idf * weight
        out[rid] = score
    return out


def ref_order(scores):
    return sorted(scores, key=lambda rid: (-scores[rid], rid))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    here = os.path.dirname(os.path.abspath(__file__))
    exe = args[0] if args else os.path.join(here, '..', '..', 'holotheca-cli', 'zig-out', 'bin', 'holotheca.exe')
    tmp = tempfile.mkdtemp(prefix='holo-bm25-')
    failed = 0
    checks = 0

    def check(cond, label, detail=''):
        nonlocal failed, checks
        checks += 1
        if not cond:
            failed += 1
            print('FAIL', label, detail[:400])

    def run(sql, bundle, extra=None):
        return subprocess.run([exe] + (extra or []) + ['sql', bundle] + ([sql] if isinstance(sql, str) else [sql]),
                              capture_output=True)

    def q(bundle, sql, extra=None):
        p = subprocess.run([exe, 'sql', bundle] + (extra or []) + [sql], capture_output=True)
        if p.returncode != 0:
            raise RuntimeError('sql failed: %s :: %s' % (sql, p.stderr.decode('utf-8', 'replace')[:300]))
        return json.loads(p.stdout.decode('utf-8'))

    def close(a, b, tol=1e-9):
        return abs(a - b) <= tol

    # Fixed T01 example bundle
    fixed = os.path.join(tmp, 'fixed.holobundle')
    fixed_rows = [(1, 'a a b'), (2, 'a b c'), (3, 'a b c d e f'), (4, 'b c d e')]
    build(fixed, [('docs', [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)], fixed_rows)])
    exp_fixed = ref_bm25(fixed_rows, 'a')
    check(close(exp_fixed[1], 0.5275192448169487), 'reference fixed score 1')
    check(close(exp_fixed[2], 0.39730879831149934), 'reference fixed score 2')
    check(close(exp_fixed[3], 0.2961075006283816), 'reference fixed score 3')

    # Corpus fixture: row order != primary-key order, includes empty and NULL text.
    corpus = os.path.join(tmp, 'corpus.holobundle')
    corpus_rows = [(10, 'a b a'), (2, 'a b a'), (7, 'b c'), (3, ''), (5, None),
                   (1, 'a c a a'), (4, 'a b c a'), (8, 'c c c'), (6, 'x' * 40 + ' a')]
    build(corpus, [('docs', [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)], corpus_rows)])
    empty_text = os.path.join(tmp, 'empty_text.holobundle')
    build(empty_text, [('docs', [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)],
                        [(1, ''), (2, '')])])
    all_null = os.path.join(tmp, 'all_null.holobundle')
    build(all_null, [('docs', [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)],
                      [(1, None), (2, None)])])
    other = os.path.join(tmp, 'other.holobundle')
    build(other, [('docs', [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)],
                   fixed_rows), ('extra', [('id', 'INTEGER', True, True), ('v', 'TEXT', False, False)], [(1, 'a')])])

    # 1. SQL BM25 scores on corpus, explicit ORDER BY score DESC, tie -> PK ASC
    for query in ['a', 'a b', 'a a b', 'c', 'x', 'zzznomatch']:
        exp = ref_bm25(corpus_rows, query)
        rows = q(corpus, "SELECT id, BM25(body,'%s') AS score FROM docs ORDER BY score DESC" % query)
        got = {r['id']: r['score'] for r in rows}
        got_nonnull = {k: v for k, v in got.items() if v is not None}
        check(set(got_nonnull) == set(exp) and all(close(got_nonnull[k], exp[k]) for k in exp) and got.get(5) is None,
              'sql scores %r' % query, str((got, exp))[:300])
        ids = [r['id'] for r in rows]
        # A NULL text yields NULL score and sorts last for ORDER BY score DESC.
        exp_ids = sorted(exp, key=lambda rid: (-exp[rid], rid)) + [5] if query != 'zzznomatch' else list(exp)
        if query == 'zzznomatch':
            check(len(ids) == len(set(ids)), 'nomatch rows unique')
        else:
            check(ids == exp_ids, 'sql order %r' % query, '%r vs %r' % (ids, exp_ids))

    # 2. Default order (no ORDER BY) with BM25 projection must be score DESC, PK ASC.
    exp_ab = ref_bm25(corpus_rows, 'a b')
    rows = q(corpus, "SELECT id, BM25(body,'a b') AS score FROM docs")
    check([r['id'] for r in rows] == sorted(exp_ab, key=lambda rid: (-exp_ab[rid], rid)) + [5],
          'sql implicit bm25 order', str([r['id'] for r in rows]))
    # 3. Duplicate query terms score once.
    a = q(corpus, "SELECT id, BM25(body,'a b') AS score FROM docs ORDER BY id")
    b = q(corpus, "SELECT id, BM25(body,'a a b') AS score FROM docs ORDER BY id")
    check(len(a) == len(b) and all(x['id'] == y['id'] and
          ((x['score'] is None and y['score'] is None) or
           (x['score'] is not None and y['score'] is not None and close(x['score'], y['score'])))
          for x, y in zip(a, b)),
          'duplicate query terms score once')
    # 4. Statistics are taken before WHERE/LIMIT/OFFSET: filter to two rows, same full-corpus scores.
    sub = q(corpus, "SELECT id, BM25(body,'a') AS score FROM docs WHERE id IN (2,7) ORDER BY score DESC")
    exp_a = ref_bm25(corpus_rows, 'a')
    check([r['id'] for r in sub] == [2, 7] and close(sub[0]['score'], exp_a[2]) and close(sub[1]['score'], exp_a[7]),
          'stats before WHERE/LIMIT', str(sub))
    sub2 = q(corpus, "SELECT id, BM25(body,'a') AS score FROM docs ORDER BY score DESC LIMIT 2")
    check([r['id'] for r in sub2] == ref_order(exp_a)[:2] and close(sub2[0]['score'], exp_a[sub2[0]['id']]),
          'stats before LIMIT')
    # 5. Empty/NULL document sets return empty rather than division by zero.
    for name, bundle, query in [('empty_text', empty_text, 'a'), ('all_null', all_null, 'a')]:
        p = subprocess.run([exe, 'sql', bundle, "SELECT id, BM25(body,'%s') AS score FROM docs ORDER BY score DESC" % query],
                           capture_output=True)
        try:
            arr = json.loads(p.stdout.decode('utf-8'))
            check(p.returncode == 0 and arr == [], 'no valid docs -> empty ' + name, p.stdout[:200].decode('utf-8', 'replace'))
        except Exception as exc:
            check(False, 'no valid docs -> empty ' + name, repr(exc) + ' ' + p.stderr[:160].decode('utf-8', 'replace'))
    # 6. Errors: no query tokens, BM25 outside projection, two BM25s, non-TEXT column, join.
    error_cases = [
        ([corpus], "SELECT id, BM25(body,'---') AS score FROM docs"),
        ([corpus], "SELECT id FROM docs WHERE BM25(body,'a') > 0"),
        ([corpus], "SELECT BM25(body,'a') AS x, BM25(body,'b') AS y FROM docs"),
        ([corpus], "SELECT id, BM25(id,'1') AS score FROM docs"),
        ([other], "SELECT a.id, BM25(a.body,'a') AS score FROM docs a JOIN extra e ON a.id = e.id"),
    ]
    for bdls, sql in error_cases:
        p = subprocess.run([exe, 'sql', bdls[0], sql], capture_output=True)
        check(p.returncode != 0 and p.stdout == b'' and p.stderr != b'', 'bm25 reject unsupported', sql + ' :: ' + p.stderr[:160].decode('utf-8', 'replace'))

    # 7. EXPLAIN reports statistics, analysis identity, access and timing/cache fields.
    p = subprocess.run([exe, 'sql', corpus, "EXPLAIN SELECT id, BM25(body,'a b') AS score FROM docs"], capture_output=True)
    try:
        ex = json.loads(p.stdout.decode('utf-8'))
        bm = ex.get('bm25') or {}
        check(p.returncode == 0 and bm.get('N') == 8 and close(bm.get('avg_docs_len', 0), sum(len(ref_tokens(t)) for _, t in corpus_rows if t is not None) / 8.0),
              'explain bm25 N/avgdl', str(ex)[:500])
        check(bm.get('k1') == 1.2 and bm.get('b') == 0.75 and ex.get('stats_scope') == 'docs.body',
              'explain bm25 params/scope')
        check(ex.get('rank_access') == 'bm25_scan' and 'analysis_id' in ex and 'analysis_digest' in ex and
              'cache_hit' in ex and 'elapsed_ms' in ex and 'candidate_count' in ex,
              'explain bm25 fields', str(ex)[:500])
        check(bm.get('df', {}).get('a') == 5 and bm.get('df', {}).get('b') == 4, 'explain bm25 df', str(bm.get('df')))
    except Exception as exc:
        check(False, 'explain bm25 json', repr(exc) + ' ' + p.stdout[:300].decode('utf-8', 'replace') + ' ' + p.stderr[:200].decode('utf-8', 'replace'))

    # ---- CLI `holotheca search text` ----
    def search(args):
        return subprocess.run([exe, 'search', 'text'] + args, capture_output=True)

    p = search([fixed, '--table', 'docs', '--column', 'body', '--query', 'a', '--rank', 'bm25', '--top', '10', '--evidence'])
    try:
        out = json.loads(p.stdout.decode('utf-8'))
        res = out.get('results', [])
        check(p.returncode == 0 and out.get('kind') == 'holo.search.text.v1' and out.get('returned') == 3 and
              out.get('truncated') is False, 'cli search text envelope', p.stdout[:300].decode('utf-8', 'replace'))
        check([r['row']['id'] for r in res] == [1, 2, 3], 'cli search text order/scores ids', str([r['row'].get('id') for r in res]))
        check(all(close(r['score']['value'], exp_fixed[r['row']['id']]) and r['score']['channel'] == 'bm25' for r in res),
              'cli search text score values')
        r0 = res[0]
        ev = r0.get('evidence') or {}
        check(ev.get('kind') == 'holo.query.evidence.v2' and ev.get('analysis', {}).get('id') == 'holo.analysis.v1:original' and
              str(ev.get('analysis', {}).get('digest', '')).startswith('sha256:'), 'cli evidence v2 analysis', str(ev)[:400])
        check(ev.get('source', {}).get('catalog_sha256') and ev.get('score', {}).get('channel') == 'bm25' and
              'total' in ev.get('hits', {}) and 'truncated' in ev.get('hits', {}) and 'range_cap' in ev.get('hits', {}),
              'cli evidence v2 source/score/hits', str(ev)[:400])
        check(ev.get('matched_ranges') and ev['matched_ranges'][0].get('unit') == 'utf8_bytes' and
              ev['matched_ranges'][0].get('hit_kind') == 'term_any' and ev.get('hit_kinds') == ['term_any'] * len(ev.get('matched_ranges', [])),
              'cli evidence v2 ranges/hit kinds', str(ev)[:400])
    except Exception as exc:
        check(False, 'cli search text --evidence', repr(exc) + ' ' + p.stdout[:300].decode('utf-8', 'replace') + ' ' + p.stderr[:300].decode('utf-8', 'replace'))

    p = search([fixed, '--table', 'docs', '--column', 'body', '--query', 'a', '--rank', 'bm25', '--top', '2', '--evidence'])
    try:
        out = json.loads(p.stdout.decode('utf-8'))
        check(p.returncode == 0 and out.get('returned') == 2 and out.get('truncated') is True and
              [r['row']['id'] for r in out['results']] == [1, 2], 'cli search truncation', p.stdout[:300].decode('utf-8', 'replace'))
    except Exception as exc:
        check(False, 'cli search truncation', repr(exc))

    p = search([fixed, '--table', 'docs', '--column', 'body', '--query', 'a', '--rank', 'bm25', '--top', '5'])
    try:
        out = json.loads(p.stdout.decode('utf-8'))
        r0 = out['results'][0]
        check(p.returncode == 0 and 'row' in r0 and 'score' in r0 and 'source' in r0 and 'evidence' not in r0,
              'cli search without --evidence', str(r0)[:300])
    except Exception as exc:
        check(False, 'cli search without --evidence', repr(exc) + ' ' + p.stdout[:200].decode('utf-8', 'replace') + ' ' + p.stderr[:200].decode('utf-8', 'replace'))

    p = search([fixed, '--table', 'docs', '--column', 'body', '--query', 'a', '--rank', 'bm25', '--top', '5', '--lines'])
    try:
        lines = [json.loads(x) for x in p.stdout.decode('utf-8').splitlines() if x.strip()]
        check(p.returncode == 0 and len(lines) == 3 and [x['row']['id'] for x in lines] == [1, 2, 3], 'cli search --lines')
    except Exception as exc:
        check(False, 'cli search --lines', repr(exc) + ' ' + p.stderr[:200].decode('utf-8', 'replace'))

    p = search([fixed, '--table', 'docs', '--column', 'body', '--query', 'a b', '--rank', 'bm25', '--top', '10', '--all-terms'])
    try:
        out = json.loads(p.stdout.decode('utf-8'))
        check(p.returncode == 0 and [r['row']['id'] for r in out['results']] == [1, 2, 3], 'cli search --all-terms', p.stdout[:300].decode('utf-8', 'replace'))
    except Exception as exc:
        check(False, 'cli search --all-terms', repr(exc))

    # Evidence v2 range total/truncation: 40 distinct query terms in one row,
    # legacy returned matched_ranges cap is 32 but hits.total must be 40.
    many = os.path.join(tmp, 'many.holobundle')
    many_query = ' '.join('t%02d' % i for i in range(1, 41))
    build(many, [('docs', [('id', 'INTEGER', True, True), ('body', 'TEXT', False, False)], [(1, many_query)])])
    p = search([many, '--table', 'docs', '--column', 'body', '--query', many_query,
                '--rank', 'bm25', '--top', '1', '--evidence'])
    try:
        ev = json.loads(p.stdout.decode('utf-8'))['results'][0]['evidence']
        check(p.returncode == 0 and len(ev['matched_ranges']) == 32 and ev['hits']['returned'] == 32 and
              ev['hits']['total'] == 40 and ev['hits']['truncated'] is True and ev['hits']['range_cap'] == 32,
              'cli evidence v2 hit total/truncation beyond 32', str(ev.get('hits')))
    except Exception as exc:
        check(False, 'cli evidence v2 hit total/truncation beyond 32', repr(exc) + ' ' + p.stderr[:200].decode('utf-8', 'replace'))

    p = search([fixed, '--table', 'docs', '--column', 'body', '--query', '---', '--rank', 'bm25', '--top', '5'])
    check(p.returncode != 0 and b'E_NO_TOKENS' in p.stderr and p.stdout == b'', 'cli search no-token error', p.stderr[:200].decode('utf-8', 'replace'))
    p = search([fixed, '--table', 'docs', '--column', 'body', '--query', 'a', '--rank', 'bm25', '--top', '5', '--profile', 'bogus'])
    check(p.returncode == 2 and b'E_USAGE' in p.stderr, 'cli search unknown profile', p.stderr[:200].decode('utf-8', 'replace'))
    p = search([fixed, '--table', 'docs', '--column', 'body', '--query', 'a', '--rank', 'bm25', '--top', '0'])
    check(p.returncode == 2 and b'E_USAGE' in p.stderr, 'cli search bad top', p.stderr[:200].decode('utf-8', 'replace'))
    p = search([fixed, '--sources', 'sources.json', '--query', 'a', '--rank', 'bm25', '--top', '5'])
    check(p.returncode == 2 and b'E_' in p.stderr, 'cli search unsupported sources option', p.stderr[:200].decode('utf-8', 'replace'))

    print('query_bm25_smoke: %s - %d checks, %d failed' % ('PASS' if failed == 0 else 'FAIL', checks, failed))
    if '--keep' not in sys.argv:
        shutil.rmtree(tmp, ignore_errors=True)
    else:
        print('kept', tmp)
    sys.exit(0 if failed == 0 else 1)


if __name__ == '__main__':
    main()
