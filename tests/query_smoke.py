#!/usr/bin/env python3
"""Black-box regression for native holo-query SQL on a synthetic Holobundle.

Usage: python query_smoke.py [path-to-holotheca(.exe)] [--keep]
Requires Python 3.14 compression.zstd for the compressed builder (optional;
the bundle is valid uncompressed if zstd is unavailable).
"""
import base64, json, os, re, struct, subprocess, sys, tempfile, zlib, hashlib

def u32(v): return struct.pack('<I', v)
def u64(v): return struct.pack('<Q', v)
def enc(v):
    if v is None: return b'\x00'
    if isinstance(v, bool): raise TypeError
    if isinstance(v, int): return b'\x01' + struct.pack('<q', v)
    if isinstance(v, float): return b'\x02' + struct.pack('<d', v)
    if isinstance(v, str):
        b = v.encode('utf-8'); return b'\x03' + u32(len(b)) + b
    if isinstance(v, tuple) and v[0] == 'blob': return b'\x04' + u32(len(v[1])) + v[1]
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
    catalog = {"format": "holo.bundle", "version": 1, "package_id": "synthetic-query-test",
               "block_size": 65536, "source": {"path": "synthetic", "bytes": 1, "sha256": "0"*64},
               "corpora": [], "tables": cats, "attachments": [], "native_indexes": []}
    cat = json.dumps(catalog, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    blocks = []
    for i in range(0, len(logical), 65536):
        raw = bytes(logical[i:i+65536]); stored = raw; codec = 0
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
        f.write(h); [f.write(b) for b in blocks]; f.write(bt_data); f.write(cat); f.write(footer)

def make_bundle(path):
    items_cols = [("id","INTEGER",1,1),("name","TEXT",0,0),("category","TEXT",0,0),
                  ("price","REAL",0,0),("qty","INTEGER",0,0),("note","TEXT",0,0),("blobval","BLOB",0,0)]
    items = [
        (1,'apple','fruit',1.5,10,None,('blob',b'\x00\x01\x02')),
        (2,'banana','fruit',0.5,20,'',('blob',b'')),
        (3,'Carrot','veg',2.0,None,'hello world',None),
        (4,'',None,3.0,5,"it's ok",('blob',b'\xff\x00')),
        (5,'apple pie','fruit',None,2,'NULL',None),
        (6,'日期','中文',-1.25,0,'混合abc123',None),
        (7,'null',None,0.0,1,'zero',None),
        (8,'ANCHOR','fruit',9.5,3,'boundary',None),
    ]
    orders_cols = [("order_id","INTEGER",1,0),("item_id","INTEGER",0,0),("buyer","TEXT",0,0),("qty","INTEGER",0,0)]
    orders = [(100,1,'alice',2),(101,1,'bob',1),(102,2,'alice',5),(103,4,'carol',1),(104,99,'dave',1),(105,None,'erin',1)]
    nullkey_cols = [("k","INTEGER",0,0),("g","TEXT",0,0),("v","TEXT",0,0)]
    nullkey = [(1,'a','x'),(None,'a','y'),(None,None,'z'),(2,'a','w'),(1,'a','v')]
    long_cols = [("id","INTEGER",1,1),("body","TEXT",0,0)]
    long_rows = [(1,'x'*200000),(2,'ab\x00cd'),(3,'tail')]
    build(path, [
        ("items", items_cols, items), ("orders", orders_cols, orders),
        ("empty_t", [("id","INTEGER",0,0),("v","TEXT",0,0)], []),
        ("nullkey", nullkey_cols, nullkey), ("longtext", long_cols, long_rows),
    ])
    return items, orders

def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    here = os.path.dirname(os.path.abspath(__file__))
    exe = args[0] if args else os.path.join(here, '..', '..', 'holotheca-cli', 'zig-out', 'bin', 'holotheca.exe')
    tmp = tempfile.mkdtemp(prefix='holo-query-')
    bundle = os.path.join(tmp, 'synth.holobundle')
    items, orders = make_bundle(bundle)

    def safe(v):
        if isinstance(v, tuple) and v and v[0] == 'blob':
            return {"base64": base64.b64encode(v[1]).decode('ascii')}
        if isinstance(v, (list, tuple)): return [safe(x) for x in v]
        if isinstance(v, dict): return {k: safe(x) for k, x in v.items()}
        return v

    def q(sql):
        p = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
        assert p.returncode == 0, (sql, p.stderr.decode('utf-8', 'replace'))
        return json.loads(p.stdout.decode('utf-8'))

    item_cols = ["id","name","category","price","qty","note","blobval"]
    all_rows = [{c: safe(v) for c, v in zip(item_cols, row)} for row in items]
    checks = [
        ("SELECT * FROM items ORDER BY id", all_rows),
        ("SELECT id, name AS label FROM items WHERE id = 6", [{"id":6,"label":"日期"}]),
        ("SELECT id FROM items WHERE id = '6'", [{"id":6}]),
        ("SELECT name FROM items WHERE name = 6", []),
        ("SELECT id FROM items WHERE category IS NULL ORDER BY id", [{"id":4},{"id":7}]),
        ("SELECT id FROM items WHERE NOT (id = 1 OR id = 2) ORDER BY id", [{"id":3},{"id":4},{"id":5},{"id":6},{"id":7},{"id":8}]),
        ("SELECT id FROM items WHERE id BETWEEN 2 AND 4 ORDER BY id", [{"id":2},{"id":3},{"id":4}]),
        ("SELECT id FROM items WHERE id IN (1, 3, 8) ORDER BY id", [{"id":1},{"id":3},{"id":8}]),
        ("SELECT id FROM items WHERE id NOT IN (1, NULL) ORDER BY id", []),
        ("SELECT id FROM items WHERE name LIKE 'a%' ORDER BY id", [{"id":1},{"id":5},{"id":8}]),
        ("SELECT id FROM items WHERE name LIKE '_pple' ORDER BY id", [{"id":1}]),
        ("SELECT id FROM items WHERE CONTAINS(note, 'abc')", [{"id":6}]),
        ("SELECT id FROM items ORDER BY price NULLS FIRST", [{"id":5},{"id":6},{"id":7},{"id":2},{"id":1},{"id":3},{"id":4},{"id":8}]),
        ("SELECT id FROM items ORDER BY qty ASC, id DESC", [{"id":3},{"id":6},{"id":7},{"id":5},{"id":8},{"id":4},{"id":1},{"id":2}]),
        ("SELECT id, price + qty AS total FROM items WHERE id IN (1,6) ORDER BY id", [{"id":1,"total":11.5},{"id":6,"total":-1.25}]),
        ("SELECT COUNT(*) AS n FROM empty_t", [{"n":0}]),
        ("SELECT k, COUNT(*) AS n FROM nullkey GROUP BY k ORDER BY k", [{"k":None,"n":2},{"k":1,"n":2},{"k":2,"n":1}]),
        ("SELECT category, COUNT(*) AS n FROM items GROUP BY category HAVING COUNT(*) > 2 ORDER BY category", [{"category":"fruit","n":4}]),
        ("SELECT DISTINCT category FROM items ORDER BY category", [{"category":None},{"category":"fruit"},{"category":"veg"},{"category":"中文"}]),
        ("SELECT id FROM items ORDER BY id LIMIT 3 OFFSET 2", [{"id":3},{"id":4},{"id":5}]),
        ("SELECT id FROM items ORDER BY id LIMIT 2, 3", [{"id":3},{"id":4},{"id":5}]),
        ("SELECT COUNT(*) AS n FROM items WHERE id > 100", [{"n":0}]),
        ("SELECT SUM(qty) AS s, AVG(qty) AS a, MIN(qty) AS mn, MAX(qty) AS mx, COUNT(qty) AS c FROM items", [{"s":41,"a":41/7,"mn":0,"mx":20,"c":7}]),
        ("SELECT COUNT(DISTINCT category) AS c, COUNT(DISTINCT qty) AS q FROM items", [{"c":3,"q":7}]),
        ("SELECT i.id, o.buyer, o.qty FROM items i JOIN orders o ON i.id = o.item_id ORDER BY o.order_id",
         [{"id":1,"buyer":"alice","qty":2},{"id":1,"buyer":"bob","qty":1},{"id":2,"buyer":"alice","qty":5},{"id":4,"buyer":"carol","qty":1}]),
        ("SELECT o.buyer, COUNT(*) AS n, SUM(i.qty) AS q FROM items i JOIN orders o ON i.id = o.item_id GROUP BY o.buyer ORDER BY o.buyer",
         [{"buyer":"alice","n":2,"q":30},{"buyer":"bob","n":1,"q":10},{"buyer":"carol","n":1,"q":5}]),
        ("SELECT LOWER(name) AS l, UPPER(name) AS u, LENGTH(name) AS n FROM items WHERE id IN (3,6) ORDER BY id",
         [{"l":"carrot","u":"CARROT","n":6},{"l":"日期","u":"日期","n":2}]),
        ("SELECT body FROM longtext WHERE id = 1", [{"body":"x"*200000}]),
        ("SELECT body FROM longtext WHERE id = 2", [{"body":"ab\x00cd"}]),
        ("SELECT SNIPPET('甲😀康熙字典📕乙', '康熙字典', 1) AS s FROM items LIMIT 1",
         [{"s":"…😀[康熙字典]📕…"}]),
        ("SELECT SNIPPET(name,'APPLE',0) AS s, HIGHLIGHT(name,'apple') AS h "
         "FROM items WHERE PHRASE(name,'APPLE') ORDER BY id",
         [{"s":"[apple]","h":"[apple]"}, {"s":"[apple]…","h":"[apple] pie"}]),
        ("SELECT SNIPPET('a New-York map','new york') AS s, "
         "HIGHLIGHT('New-York + NEW york','New York') AS h FROM items LIMIT 1",
         [{"s":"a [New-York] map","h":"[New-York] + [NEW york]"}]),
        ("SELECT SNIPPET('人人人','人人') AS s, HIGHLIGHT('人人人','人人') AS h, "
         "PHRASE_COUNT('人人人','人人') AS n FROM items LIMIT 1",
         [{"s":"[人人]人","h":"[人人人]","n":2}]),
        ("SELECT HIGHLIGHT('甲甲','甲') AS h, SNIPPET('甲乙丙','丙',1) AS s "
         "FROM items LIMIT 1", [{"h":"[甲][甲]","s":"…乙[丙]"}]),
        ("SELECT SNIPPET(name,'app') AS s, HIGHLIGHT(name,'app') AS h, "
         "PHRASE_COUNT(name,'app') AS n FROM items WHERE id IN (1,4) ORDER BY id",
         [{"s":None,"h":"apple","n":0},{"s":None,"h":"","n":0}]),
        ("SELECT SNIPPET(NULL,'a') AS s, HIGHLIGHT('ab',NULL) AS h, "
         "PHRASE_COUNT(NULL,'a') AS n, SNIPPET('a','a',NULL) AS r FROM items LIMIT 1",
         [{"s":None,"h":None,"n":None,"r":None}]),
        ("SELECT SNIPPET(body,'cd',1) AS s, HIGHLIGHT(body,'ab cd') AS h "
         "FROM longtext WHERE id = 2", [{"s":"…\x00[cd]","h":"[ab\x00cd]"}]),
        (f"SELECT PHRASE_COUNT('{'书'*300}','书') AS n, "
         f"HIGHLIGHT('{'书'*300}','书') AS h FROM items LIMIT 1",
         [{"n":300,"h":"[书]"*300}]),
        ("SELECT PRINTF('%s=%d', 'x', 5) AS a, FORMAT('%.2f', 3.14159) AS b, "
         "PRINTF('%q|%Q', 'a''b', 'a''b') AS c, "
         "PRINTF('%% %4d %x', 7, 255) AS d, PRINTF(NULL) AS e, "
         "PRINTF('%q|%Q', NULL, NULL) AS f, "
         "PRINTF('%-5s|%05d|%#x|%.3g', 'a', -7, 255, 1.23456) AS g, "
         "PRINTF('%c%c', 'ABC', 65) AS h, PRINTF('%c', NULL) AS i, "
         "PRINTF('%s|%d|%f|%x', NULL, NULL, NULL, NULL) AS j, "
         "PRINTF('%q|%Q', '', '') AS k, "
         "PRINTF('%*d|%.*f|%*.*f', 5, 42, 2, 3.14159, 8, 2, 3.14159) AS l, "
         "PRINTF('%p|%08p|%p', 255, 255, 'x') AS m, "
         "PRINTF('a%nb%n', 5) AS n, "
         "PRINTF('%w|%z', NULL, NULL) AS o, "
         "PRINTF('%*d|%*d', -5, 42, 5, 42) AS p, "
         "PRINTF('%zu', 42) AS q, SQLITE_VERSION() AS r "
         "FROM items WHERE id = 1",
         [{"a":"x=5","b":"3.14","c":"a''b|'a''b'","d":"%    7 ff","e":None,
           "f":"(NULL)|NULL","g":"a    |-0007|0xff|1.23","h":"A6","i":"\x00",
           "j":"|0|0.000000|0","k":"|''","l":"   42|3.14|    3.14",
           "m":"FF|000000FF|0","n":"ab","o":"(NULL)|",
           "p":"42   |   42","q":"42u","r":"3.54.0"}]),
        ("SELECT PRINTF('%w|%q|%Q', 'a\"b', 'a''b', 'a''b') AS a, "
         "PRINTF('%05s|%+5s|%-5s|', 'ab', 'ab', 'ab') AS b, "
         "PRINTF('%5.3c|%.3c|%c', '中', 'ab', '中x') AS c, "
         "PRINTF('%!4s|%!.3q|%.4s', '中a', '中文a', '中abc') AS d, "
         "PRINTF('%,d|%,u|%,+012.2f', 1234567, -1, 1234.5) AS e, "
         "PRINTF('%5%|%05%|%-5%|') AS f, "
         "PRINTF('%8q|%-8Q|%8w', NULL, NULL, NULL) AS g, "
         "PRINTF('%.2Q|%.2w', 'abcdef', 'a\"bcd') AS h "
         "FROM items WHERE id = 1",
         [{"a":"a\"\"b|a''b|'a''b'", "b":"   ab|   ab|ab   |",
           "c":"  中中中|aaa|中", "d":"  中a|中文a|中a",
           "e":"1,234,567|18,446,744,073,709,551,615|+0001,234.50",
           "f":"    %|    %|%    |", "g":"  (NULL)|NULL    |  (NULL)",
           "h":"'ab'|a\"\""}]),
        ("SELECT PRINTF('%#q|%#Q', 'a'||CHAR(1)||'b''c', "
         "'a'||CHAR(1)||'b''c') AS a, "
         "PRINTF('%r|%+08.4r|%.4r|%-8r|', 1, 1, -1, 2) AS b, "
         "PRINTF('%#p|%#08p|%#12p|%#p', 255, 255, 255, 0) AS c, "
         "PRINTF('abc%ydef') AS d, PRINTF('abc%') AS e, "
         "PRINTF('%zu|%zd', 42, 42) AS f "
         "FROM items WHERE id = 1",
         [{"a":"a\\u0001b''c|unistr('a\\u0001b''c')",
           "b":"1st|+00001st|-01st|2nd     |",
           "c":"0xFF|0x000000FF|        0xFF|0",
           "d":"abc", "e":"abc%", "f":"42u|42d"}]),
        ("SELECT PRINTF('%!f|%!e|%!g|%!E|%!G', 1.5, 1.5, 1e20, 1.5, 1e20) AS a, "
         "PRINTF('%!.0f|%!12.3f|%!+010.2f', 123.456, 123.456, 123.456) AS b, "
         "PRINTF('%!010.2f|%!-10.2f|', 0.0, -0.0) AS c, "
         "PRINTF('%!.2f|%!,+012.2f', 1.5, 1234.5) AS d, "
         "PRINTF('%!g|%!g|%!g', 123456.789, 0.0001, 1234567.5) AS e, "
         "PRINTF('abc%Fdef|abc%!Fdef', 1.5, 1.5) AS f "
         "FROM items WHERE id = 1",
         [{"a":"1.5|1.5e+00|1.0e+20|1.5E+00|1.0E+20",
           "b":"123.0|     123.456|+000123.46",
           "c":"00000000.0|0.0       |",
           "d":"1.5|+00001,234.5",
           "e":"123457.0|0.0001|1.23457e+06", "f":"abc"}]),
    ]
    failed = 0
    for sql, expected in checks:
        try:
            got = q(sql)
            if got != expected:
                print('FAIL', sql, '\n got', json.dumps(got, ensure_ascii=False)[:300], '\n exp', json.dumps(expected, ensure_ascii=False)[:300])
                failed += 1
        except Exception as e:
            print('FAIL', sql, e); failed += 1
    # EXPLAIN must report the chosen path; synthetic bundle has no native index.
    p = subprocess.run([exe, 'sql', bundle, "EXPLAIN SELECT id FROM items WHERE id = 1"], capture_output=True)
    if p.returncode != 0 or json.loads(p.stdout)['access'] != 'full_scan':
        print('FAIL explain access', p.returncode, p.stdout, p.stderr); failed += 1
    for bad in ["INSERT INTO items VALUES (9)", "DELETE FROM items", "SELECT 1; SELECT 2",
                "SELECT * FROM nope", "SELECT no_such FROM items", "SELECT * FROM items WHERE",
                "EXPLAIN SELECT LONG_CHECK FROM (SELECT 1)",
                "SELECT SQLITE_VERSION(1) FROM items"]:
        p = subprocess.run([exe, 'sql', bundle, bad], capture_output=True)
        if p.returncode == 0 or p.stdout:
            print('FAIL expected rejection', bad, p.returncode, p.stdout[:80]); failed += 1
    p = subprocess.run([exe, 'sql', bundle,
                        "SELECT CASE WHEN id = 2 THEN JSON('{bad') ELSE id END AS v "
                        "FROM items LIMIT 2"], capture_output=True)
    try:
        if p.returncode == 0 or json.loads(p.stdout) != [{"v": 1}]:
            print('FAIL runtime error keeps streamed JSON valid', p.returncode, p.stdout[:160], p.stderr[:160]); failed += 1
    except Exception as exc:
        print('FAIL runtime error keeps streamed JSON valid', repr(exc), p.returncode, p.stdout[:160]); failed += 1
    # --lines and --abort-after
    p = subprocess.run([exe, 'sql', bundle, '--lines', 'SELECT id FROM items ORDER BY id LIMIT 3'], capture_output=True)
    lines = p.stdout.decode().strip().splitlines()
    if p.returncode != 0 or [json.loads(x)['id'] for x in lines] != [1, 2, 3]:
        print('FAIL --lines', p.returncode, p.stdout, p.stderr); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--lines', '--abort-after', '2', 'SELECT id FROM items ORDER BY id'], capture_output=True)
    if p.returncode == 0 or p.stdout.decode().count('\n') != 2:
        print('FAIL --abort-after', p.returncode, p.stdout, p.stderr); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--abort-after', '2', 'SELECT id FROM items ORDER BY id'], capture_output=True)
    try:
        if p.returncode == 0 or json.loads(p.stdout) != [{"id": 1}, {"id": 2}]:
            print('FAIL --abort-after JSON closure', p.returncode, p.stdout[:160], p.stderr[:160]); failed += 1
    except Exception as exc:
        print('FAIL --abort-after JSON closure', repr(exc), p.returncode, p.stdout[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--abort-after', '0', 'SELECT id FROM items ORDER BY id'], capture_output=True)
    try:
        if p.returncode == 0 or json.loads(p.stdout) != []:
            print('FAIL --abort-after zero JSON', p.returncode, p.stdout[:160], p.stderr[:160]); failed += 1
    except Exception as exc:
        print('FAIL --abort-after zero JSON', repr(exc), p.returncode, p.stdout[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--lines', '--abort-after', '0', 'SELECT id FROM items ORDER BY id'], capture_output=True)
    if p.returncode == 0 or p.stdout:
        print('FAIL --abort-after zero lines', p.returncode, p.stdout[:160], p.stderr[:160]); failed += 1
    # Optional verifiable evidence envelope (default JSON remains unchanged).
    ev_checks = 0
    for expr, reason in [("SNIPPET(name,'a',-1)", b'radius'),
                         ("SNIPPET(name,'a',4097)", b'radius'),
                         ("SNIPPET(name,'a',1.5)", b'radius'),
                         ("HIGHLIGHT(name,'---')", b'no tokens'),
                         ("PHRASE_COUNT(name,'')", b'no tokens'),
                         ("HIGHLIGHT(id,'a')", b'TEXT'),
                         ("SNIPPET(name)", b'arguments'),
                         ("PHRASE_COUNT(name,'x',1)", b'arguments')]:
        p = subprocess.run([exe, 'sql', bundle, f"SELECT {expr} FROM items LIMIT 1"],
                           capture_output=True)
        if p.returncode == 0 or reason not in p.stderr:
            print('FAIL phrase display rejection', expr, p.stderr[:160]); failed += 1
        ev_checks += 1
    p = subprocess.run([exe, 'sql', bundle, '--lines', '--evidence',
                        "SELECT SNIPPET(note,'abc123',1) AS s, HIGHLIGHT(note,'ABC123') AS h, "
                        "PHRASE_COUNT(note,'abc123') AS n FROM items WHERE PHRASE(note,'abc123')"],
                       capture_output=True)
    try:
        env = json.loads(p.stdout)
        assert p.returncode == 0 and env['row'] == {'s':'…合[abc123]','h':'混合[abc123]','n':1}
        assert env['evidence']['matched_ranges'] == [
            {'column':'note','byte_start':6,'byte_end':12,'unit':'utf8_bytes'}]
        ev_checks += 1
    except Exception as exc:
        print('FAIL phrase display evidence', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--evidence',
                        "SELECT id, name FROM items WHERE PHRASE(name, 'apple') ORDER BY id"], capture_output=True)
    try:
        env = json.loads(p.stdout)
        assert p.returncode == 0 and len(env) == 2
        assert [x['row']['id'] for x in env] == [1, 5]
        for x, idx in zip(env, [0, 4]):
            e = x['evidence']
            assert e['kind'] == 'holo.query.evidence.v1'
            assert e['source'] == {'format': 'holo.bundle.v1', 'package_id': 'synthetic-query-test',
                                   'catalog_sha256': e['source']['catalog_sha256'],
                                   'file_size': os.path.getsize(bundle)}
            assert re.fullmatch(r'[0-9a-f]{64}', e['source']['catalog_sha256'])
            assert e['table'] == 'items' and e['row_index'] == idx
            assert e['row_record_bytes'] > 0 and re.fullmatch(r'[0-9a-f]{64}', e['row_sha256'])
            assert e['primary_key'] == {'column': 'id', 'value': x['row']['id']}
            assert e['matched_ranges'] == [{'column': 'name', 'byte_start': 0, 'byte_end': 5, 'unit': 'utf8_bytes'}]
            assert e['access'] == {'path': 'full_scan', 'index': None}
            assert 'row_exists' in e['assertions'] and 'row_sha256_of_raw_record_bytes' in e['assertions']
        ev_checks += 1
    except Exception as exc:
        print('FAIL evidence phrase envelope', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--evidence',
                        "SELECT id, name FROM items WHERE PHRASE(name, '日期')"], capture_output=True)
    try:
        env = json.loads(p.stdout)[0]; e = env['evidence']
        assert env['row'] == {'id': 6, 'name': '日期'} and e['row_index'] == 5
        assert e['primary_key'] == {'column': 'id', 'value': 6}
        assert e['matched_ranges'] == [{'column': 'name', 'byte_start': 0, 'byte_end': 6, 'unit': 'utf8_bytes'}]
        ev_checks += 1
    except Exception as exc:
        print('FAIL evidence CJK range', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--lines', '--evidence',
                        'SELECT id, qty FROM items WHERE id IN (1, 3, 6) ORDER BY id DESC LIMIT 2'], capture_output=True)
    try:
        lines = [json.loads(l) for l in p.stdout.decode().strip().splitlines()]
        assert p.returncode == 0 and [x['row']['id'] for x in lines] == [6, 3]
        assert [x['evidence']['row_index'] for x in lines] == [5, 2]
        assert [x['evidence']['primary_key']['value'] for x in lines] == [6, 3]
        assert all(x['evidence']['matched_ranges'] == [] for x in lines)
        ev_checks += 1
    except Exception as exc:
        print('FAIL evidence --lines materialized', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--evidence',
                        "SELECT DISTINCT category FROM items WHERE category = 'fruit'"], capture_output=True)
    try:
        env = json.loads(p.stdout); assert len(env) == 1 and env[0]['row'] == {'category': 'fruit'}
        assert env[0]['evidence']['row_index'] == 0 and env[0]['evidence']['primary_key']['value'] == 1
        ev_checks += 1
    except Exception as exc:
        print('FAIL evidence DISTINCT', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--evidence',
                        "SELECT id, note FROM items WHERE CONTAINS(note, 'abc')"], capture_output=True)
    try:
        env = json.loads(p.stdout); assert env[0]['row']['id'] == 6 and env[0]['evidence']['matched_ranges'] == []
        ev_checks += 1
    except Exception as exc:
        print('FAIL evidence CONTAINS is not token index', repr(exc)); failed += 1
    for bad in ["SELECT COUNT(*) FROM items", "SELECT category, COUNT(*) FROM items GROUP BY category",
                "EXPLAIN SELECT id FROM items WHERE id = 1"]:
        p = subprocess.run([exe, 'sql', bundle, '--evidence', bad], capture_output=True)
        if p.returncode == 0 or p.stdout:
            print('FAIL evidence should reject', bad, p.returncode, p.stdout[:80]); failed += 1
        else:
            ev_checks += 1
    # External merge sort: tiny buffer forces one row per run; compare against
    # the default in-memory ORDER BY output and check cleanup / explicit errors.
    sp_checks = 0
    spill_dir = os.path.join(tmp, 'spill')
    os.makedirs(spill_dir)
    for sql in ["SELECT id, name, price FROM items ORDER BY price NULLS LAST, id DESC",
                "SELECT id, qty FROM items ORDER BY qty ASC, id ASC"]:
        a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
        b = subprocess.run([exe, 'sql', bundle, '--memory-limit', '1', '--temp-dir', spill_dir, sql],
                           capture_output=True)
        if a.returncode != 0 or b.returncode != 0 or a.stdout != b.stdout or os.listdir(spill_dir):
            print('FAIL external sort vs memory', sql, a.returncode, b.returncode, b.stderr[:160]); failed += 1
        else:
            sp_checks += 1
    sql = "SELECT id, name FROM items WHERE PHRASE(name, 'apple') OR id = 6 ORDER BY name"
    a = subprocess.run([exe, 'sql', bundle, '--lines', '--evidence', sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--lines', '--evidence', '--memory-limit', '1',
                        '--temp-dir', spill_dir, sql], capture_output=True)
    if a.returncode != 0 or b.returncode != 0 or a.stdout != b.stdout or os.listdir(spill_dir):
        print('FAIL external sort evidence', a.returncode, b.returncode, b.stderr[:160]); failed += 1
    else:
        sp_checks += 1
    p = subprocess.run([exe, 'sql', bundle, '--memory-limit', '1',
                        'SELECT id FROM items ORDER BY price NULLS LAST, id DESC'], capture_output=True)
    if p.returncode == 0 or p.stdout or b'sort memory limit' not in p.stderr:
        print('FAIL external sort needs temp dir', p.returncode, p.stdout[:80], p.stderr[:160]); failed += 1
    else:
        sp_checks += 1
    p = subprocess.run([exe, 'sql', bundle, '--memory-limit', '1',
                        'SELECT id FROM items ORDER BY id DESC LIMIT 3'], capture_output=True)
    if p.returncode != 0 or [x['id'] for x in json.loads(p.stdout)] != [8, 7, 6]:
        print('FAIL top-N remains bounded memory', p.returncode, p.stdout[:120], p.stderr[:120]); failed += 1
    else:
        sp_checks += 1
    csv_path = os.path.join(tmp, 'small.csv')
    with open(csv_path, 'w', encoding='utf-8', newline='') as f:
        f.write('n,v\n3,g\n1,a\n2,b\n')
    sql = 'SELECT n, v FROM small ORDER BY n DESC'
    a = subprocess.run([exe, 'sql', csv_path, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', csv_path, '--memory-limit', '1', '--temp-dir', spill_dir, sql],
                       capture_output=True)
    if a.returncode != 0 or b.returncode != 0 or a.stdout != b.stdout or os.listdir(spill_dir):
        print('FAIL CSV external sort', a.returncode, b.returncode, a.stderr[:120], b.stderr[:120]); failed += 1
    else:
        sp_checks += 1
    csv_bytes = open(csv_path, 'rb').read()
    csv_sha = hashlib.sha256(csv_bytes).hexdigest()
    p = subprocess.run([exe, 'sql', csv_path, '--evidence', 'SELECT n, v FROM small WHERE n = 2'],
                       capture_output=True)
    try:
        env = json.loads(p.stdout)[0]; e = env['evidence']
        assert env['row'] == {'n': '2', 'v': 'b'}
        assert e['source'] == {'format': 'holo.csv.v1', 'package_id': 'small.csv',
                               'snapshot': csv_sha, 'file_path': e['source']['file_path'],
                               'file_size': len(csv_bytes)}
        assert e['source']['file_path'].replace('\\', '/').endswith('/small.csv') or e['source']['file_path'] == 'small.csv'
        assert e['table'] == 'small' and e['row_index'] == 2 and e['row_record_bytes'] == 3
        assert e['object_id'] == f'holo:delimited:{csv_sha}#row/2'
        assert e['row_sha256'] == hashlib.sha256(b'2,b').hexdigest()
        assert e['row_hash_basis'] == 'raw_row_bytes' and e['primary_key'] is None
        assert 'row_sha256_of_raw_row_bytes' in e['assertions']
        sp_checks += 1
    except Exception as exc:
        print('FAIL CSV evidence', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', csv_path, '--evidence', '--memory-limit', '1',
                        '--temp-dir', spill_dir, 'SELECT n, v FROM small ORDER BY n DESC'], capture_output=True)
    try:
        env = json.loads(p.stdout)
        assert p.returncode == 0 and [x['row']['n'] for x in env] == ['3', '2', '1']
        assert [x['evidence']['row_index'] for x in env] == [0, 2, 1]
        assert [x['evidence']['row_sha256'] for x in env] == [
            hashlib.sha256(raw).hexdigest() for raw in (b'3,g', b'2,b', b'1,a')]
        assert not os.listdir(spill_dir)
        sp_checks += 1
    except Exception as exc:
        print('FAIL CSV evidence external sort', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--lines', '--evidence', '--memory-limit', '1',
                        '--temp-dir', spill_dir, '--abort-after', '2',
                        'SELECT id FROM items ORDER BY id DESC'], capture_output=True)
    if p.returncode == 0 or len(p.stdout.decode().strip().splitlines()) != 2 or os.listdir(spill_dir):
        print('FAIL external sort abort cleanup', p.returncode, p.stdout[:120], p.stderr[:120]); failed += 1
    else:
        sp_checks += 1
    for sql in ["SELECT category, COUNT(*) AS n FROM items GROUP BY category ORDER BY category",
                "SELECT category, SUM(qty) AS q FROM items GROUP BY category ORDER BY category LIMIT 2 OFFSET 1"]:
        a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
        b = subprocess.run([exe, 'sql', bundle, '--memory-limit', '1', '--temp-dir', spill_dir, sql],
                           capture_output=True)
        if a.returncode != 0 or b.returncode != 0 or a.stdout != b.stdout or os.listdir(spill_dir):
            print('FAIL aggregated ORDER BY external sort', sql, a.returncode, b.returncode,
                  a.stderr[:120], b.stderr[:120]); failed += 1
        else:
            sp_checks += 1
    sql = "SELECT id FROM items ORDER BY id DESC LIMIT 5000"
    a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--memory-limit', '1', '--temp-dir', spill_dir, sql],
                       capture_output=True)
    if a.returncode != 0 or b.returncode != 0 or a.stdout != b.stdout or os.listdir(spill_dir):
        print('FAIL large top-N fallback external sort', a.returncode, b.returncode,
              a.stderr[:120], b.stderr[:120]); failed += 1
    else:
        sp_checks += 1
    js_checks = 0
    json_path = os.path.join(tmp, 'items.json')
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump([{"id": 1, "name": "alpha", "active": True, "score": 10},
                   {"id": 2, "name": "beta", "active": False, "score": 20, "extra": None},
                   {"id": 3, "name": "gamma", "score": 30}], f)
    jsonl_path = os.path.join(tmp, 'rows.jsonl')
    with open(jsonl_path, 'w', encoding='utf-8') as f:
        f.write('{"id":1,"label":"one","ok":true}\n')
        f.write('{"id":2,"label":"two","ok":false,"note":"x"}\n')
        f.write('{"id":3,"label":"three"}\n')
    for extra, path, sql, expected in [
        ([], json_path, "SELECT id, name, active, score, extra FROM items ORDER BY id",
         [{"id": 1, "name": "alpha", "active": 1, "score": 10, "extra": None},
          {"id": 2, "name": "beta", "active": 0, "score": 20, "extra": None},
          {"id": 3, "name": "gamma", "active": None, "score": 30, "extra": None}]),
        ([], json_path, "SELECT COUNT(*) AS n, SUM(score) AS s FROM items WHERE active = 1 OR score >= 30",
         [{"n": 2, "s": 40}]),
        ([], jsonl_path, "SELECT id, label, ok, note FROM rows ORDER BY id",
         [{"id": 1, "label": "one", "ok": 1, "note": None},
          {"id": 2, "label": "two", "ok": 0, "note": "x"},
          {"id": 3, "label": "three", "ok": None, "note": None}]),
        (['--attach', 'a=' + json_path], jsonl_path,
         "SELECT r.label, a.name, r.ok FROM main.rows r JOIN a.items a ON r.id = a.id ORDER BY r.id",
         [{"label": "one", "name": "alpha", "ok": 1},
          {"label": "two", "name": "beta", "ok": 0},
          {"label": "three", "name": "gamma", "ok": None}]),
    ]:
        p = subprocess.run([exe, 'sql', path, *extra, sql], capture_output=True)
        try:
            assert p.returncode == 0 and json.loads(p.stdout) == expected, (p.returncode, p.stderr[:160])
            js_checks += 1
        except Exception as exc:
            print('FAIL JSON source', sql, repr(exc)); failed += 1
    nested = os.path.join(tmp, 'nested.json')
    with open(nested, 'w', encoding='utf-8') as f:
        f.write('[{"id":1,"tags":["a","b"],"meta":{"k":"v","n":2,"ok":true,"a.b":7}}]')
    malformed = os.path.join(tmp, 'bad.json')
    with open(malformed, 'w', encoding='utf-8') as f:
        f.write('[{"id":1}')
    p = subprocess.run([exe, 'sql', nested, "SELECT id, tags, meta FROM nested"], capture_output=True)
    try:
        row = json.loads(p.stdout)[0]
        assert p.returncode == 0 and row['id'] == 1
        assert isinstance(row['tags'], str) and json.loads(row['tags']) == ['a', 'b']
        assert isinstance(row['meta'], str) and json.loads(row['meta']) == {
            'k': 'v', 'n': 2, 'ok': True, 'a.b': 7}
        js_checks += 1
    except Exception as exc:
        print('FAIL JSON nested values as compact text', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', nested,
                        "SELECT id, JSON_EXTRACT(meta, '$.k') AS k, "
                        "JSON_EXTRACT(meta, '$.n') AS n, JSON_EXTRACT(tags, '$[1]') AS t, "
                        "JSON_EXTRACT(meta, '$[\"a.b\"]') AS dotted, "
                        "JSON_EXTRACT(meta, '$.\"a.b\"') AS dotted2, "
                        "JSON_EXTRACT(tags, '$[-1]') AS last, "
                        "JSON_EXTRACT(tags, '$[-9]') AS outofrange, "
                        "JSON_EXTRACT(tags, '$[#-1]') AS sqlite_last, "
                        "JSON_EXTRACT(tags, '$[#]') AS sqlite_hash, "
                        "JSON_TYPE(meta, '$.k') AS type_k, "
                        "JSON_TYPE(meta, '$.n') AS type_n, "
                        "JSON_TYPE(meta, '$.ok') AS type_ok, "
                        "JSON_TYPE('false') AS type_false, "
                        "JSON_TYPE(meta, '$.missing') AS type_missing, "
                        "JSON_TYPE(tags, '$') AS type_tags, "
                        "JSON_TYPE(meta) AS type_meta_default, "
                        "JSON_ARRAY_LENGTH(tags, '$') AS tags_len, "
                        "JSON_ARRAY_LENGTH(tags) AS tags_len_default, "
                        "JSON_ARRAY_LENGTH(meta, '$.k') AS non_array_len, "
                        "JSON_VALID(meta) AS valid_meta, "
                        "JSON_VALID('{bad}') AS invalid_json, "
                        "JSON_VALID(NULL) AS null_json, "
                        "JSON_ERROR_POSITION('{\"a\":}') AS error_pos, "
                        "JSON_ERROR_POSITION('{\"中文\":x}') AS error_pos_unicode, "
                        "JSON_ERROR_POSITION(meta) AS valid_error_pos, "
                        "JSON_KEYS(meta, '$') AS meta_keys, "
                        "JSON_KEYS(meta) AS meta_keys_default, "
                        "JSON_KEYS(tags, '$') AS tags_keys, "
                        "JSON_ARRAY(id, JSON_EXTRACT(meta, '$.k'), "
                        "JSON_EXTRACT(tags, '$[1]'), NULL) AS made_array, "
                        "JSON_OBJECT('id', id, 'note', 'x') AS made_obj, "
                        "JSON_QUOTE('a\"b') AS quoted, "
                        "JSON_UNQUOTE(JSON_QUOTE('a\"b')) AS unquoted, "
                        "JSON_QUOTE(12) AS quoted_num, "
                        "JSON_QUOTE(NULL) AS quoted_null, "
                        "JSON_PRETTY(meta, '  ') AS pretty_meta, "
                        "JSON_PRETTY('[]') AS pretty_empty, "
                        "JSON_PRETTY('null') AS pretty_null, "
                        "JSON_PATCH('{\"a\":1,\"b\":2,\"c\":{\"x\":1}}', "
                        "'{\"b\":null,\"c\":{\"y\":2},\"d\":3}') AS patched, "
                        "JSON_PATCH('{\"a\":1}', '{\"a\":null}') AS patched_empty, "
                        "JSON_REMOVE('{\"a\":1,\"b\":2,\"c\":{\"x\":1,\"y\":2}}', '$.b') AS removed_b, "
                        "JSON_REMOVE('[1,2,3]', '$[1]') AS removed_index, "
                        "JSON_REMOVE('{\"a\":1,\"b\":2}', '$.a', '$.b') AS removed_many, "
                        "JSON_REMOVE('{\"a\":1}', '$') AS removed_root, "
                        "JSON_REMOVE('[1,2,3]', '$[#-1]') AS removed_tail, "
                        "JSON_SET('{\"a\":1}', '$.b', 2) AS set_add, "
                        "JSON_SET('{}', '$.a.b', 2) AS set_nested, "
                        "JSON_SET('{}', '$.a[1]', 2) AS set_invalid_nested, "
                        "JSON_SET('[1,2]', '$[2]', 3) AS set_append, "
                        "JSON_SET('[1,2]', '$[5]', 3) AS set_beyond, "
                        "JSON_INSERT('{\"a\":1}', '$.a', 2) AS insert_existing, "
                        "JSON_INSERT('{\"a\":1}', '$.b', 2) AS insert_new, "
                        "JSON_REPLACE('{\"a\":1}', '$.a', 2) AS replace_existing, "
                        "JSON_REPLACE('{\"a\":1}', '$.b', 2) AS replace_missing, "
                        "JSON_SET('{\"a\":1}', '$.a', NULL) AS set_null, "
                        "JSON_ARRAY(JSON('{\"a\":1}')) AS json_marker_array, "
                        "JSON_OBJECT('x', JSON('[1,2]')) AS json_marker_obj, "
                        "JSON_ARRAY(JSON_EXTRACT(meta, '$')) AS json_extract_nested, "
                        "JSON(' {\"a\":1} ') AS json_minified, "
                        "JSON_SET('{\"a\":1}', '$', 2) AS set_root, "
                        "JSON_INSERT('{\"a\":1}', '$', 2) AS insert_root, "
                        "JSON_REPLACE('{\"a\":1}', '$', 2) AS replace_root, "
                        "JSON_PATCH('[1,2]', '{\"a\":1}') AS patch_nonobject, "
                        "JSON_PATCH('{\"b\":1,\"a\":2}', '{\"c\":3}') AS patch_order, "
                        "JSON_PATCH('{\"b\":1,\"a\":2}', '{\"b\":3,\"d\":4}') AS patch_order_replace, "
                        "JSON_SET('[1,2]', '$[#]', 3) AS set_hash_append, "
                        "JSON_INSERT('[1,2]', '$[#]', 3) AS insert_hash_append, "
                        "JSON_REPLACE('[1,2]', '$[#]', 3) AS replace_hash_noop, "
                        "JSON_SET('{}', '$.a[#]', 2) AS set_new_hash, "
                        "JSON_SET('{}', '$.a[#-1]', 2) AS set_new_hash_neg, "
                        "JSON_SET('{\"a\":[1]}', '$.a[#]', 2) AS set_existing_hash, "
                        "JSON_INSERT('{\"a\":[]}', '$.a[#]', 2) AS insert_empty_hash, "
                        "JSON_REPLACE('{\"a\":[1]}', '$.a[#]', 2) AS replace_existing_hash, "
                        "JSON_SET('{}', '$.a[#].b', 2) AS set_new_hash_nested, "
                        "JSON_SET('{}', '$.a[#][#]', 2) AS set_new_hash_arrays, "
                        "JSON_SET('{\"a\":[]}', '$.a[0].b', 2) AS set_nested_array, "
                        "JSON_SET('{}', '$.a[0][0]', 2) AS set_nested_arrays, "
                        "JSON_REMOVE('[1,2]', '$.missing') AS remove_missing, "
                        "JSON_ARRAY(JSON_ARRAY(1)) AS nested_array, "
                        "JSON_ARRAY(JSON_OBJECT('a',1)) AS nested_object, "
                        "JSON_ARRAY(JSON_SET('{}','$.a',1)) AS nested_set, "
                        "JSON_ARRAY(JSON_REMOVE('{\"a\":1}','$.z')) AS nested_remove, "
                        "JSON_ARRAY(JSON_PATCH('{}','{\"a\":1}')) AS nested_patch, "
                        "JSON_EXTRACT(tags, '$[*]') AS wildcard_tags, "
                        "JSON_EXTRACT(meta, '$.*') AS wildcard_meta, "
                        "JSON_EXTRACT(meta, '$.missing') AS missing FROM nested"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'id': 1, 'k': 'v', 'n': 2, 't': 'b', 'dotted': 7, 'dotted2': 7, 'last': 'b',
             'outofrange': None, 'sqlite_last': 'b', 'sqlite_hash': None,
             'type_k': 'text', 'type_n': 'integer',
             'type_ok': 'true', 'type_false': 'false',
             'type_missing': None, 'type_tags': 'array',
             'type_meta_default': 'object', 'tags_len': 2,
             'tags_len_default': 2, 'non_array_len': 0, 'valid_meta': 1,
             'invalid_json': 0, 'null_json': None,
             'error_pos': 6, 'error_pos_unicode': 7, 'valid_error_pos': 0,
             'meta_keys': '["k","n","ok","a.b"]',
             'meta_keys_default': '["k","n","ok","a.b"]', 'tags_keys': None,
             'made_array': '[1,"v","b",null]',
             'made_obj': '{"id":1,"note":"x"}',
             'quoted': '"a\\"b"', 'unquoted': 'a"b', 'quoted_num': '12',
             'quoted_null': 'null',
             'pretty_meta': '{\n  "k": "v",\n  "n": 2,\n  "ok": true,\n  "a.b": 7\n}',
             'pretty_empty': '[]', 'pretty_null': 'null',
             'patched': '{"a":1,"c":{"x":1,"y":2},"d":3}',
             'patched_empty': '{}',
             'removed_b': '{"a":1,"c":{"x":1,"y":2}}',
             'removed_index': '[1,3]', 'removed_many': '{}',
             'removed_root': None, 'removed_tail': '[1,2]',
             'set_add': '{"a":1,"b":2}', 'set_nested': '{"a":{"b":2}}',
             'set_invalid_nested': '{}',
             'set_append': '[1,2,3]', 'set_beyond': '[1,2]',
             'insert_existing': '{"a":1}', 'insert_new': '{"a":1,"b":2}',
             'replace_existing': '{"a":2}', 'replace_missing': '{"a":1}',
             'set_null': '{"a":null}',
             'json_marker_array': '[{"a":1}]',
             'json_marker_obj': '{"x":[1,2]}',
             'json_extract_nested': '[{"k":"v","n":2,"ok":true,"a.b":7}]',
             'json_minified': '{"a":1}',
             'set_root': '2', 'insert_root': '{"a":1}', 'replace_root': '2',
             'patch_nonobject': '{"a":1}',
             'patch_order': '{"b":1,"a":2,"c":3}',
             'patch_order_replace': '{"b":3,"a":2,"d":4}',
             'set_hash_append': '[1,2,3]', 'insert_hash_append': '[1,2,3]',
             'replace_hash_noop': '[1,2]', 'set_new_hash': '{"a":[2]}',
             'set_new_hash_neg': '{}',
             'set_existing_hash': '{"a":[1,2]}',
             'insert_empty_hash': '{"a":[2]}',
             'replace_existing_hash': '{"a":[1]}',
             'set_new_hash_nested': '{"a":[{"b":2}]}',
             'set_new_hash_arrays': '{"a":[[2]]}',
             'set_nested_array': '{"a":[{"b":2}]}',
             'set_nested_arrays': '{"a":[[2]]}',
             'remove_missing': '[1,2]',
             'nested_array': '[[1]]', 'nested_object': '[{"a":1}]',
             'nested_set': '[{"a":1}]', 'nested_remove': '[{"a":1}]',
             'nested_patch': '[{"a":1}]',
             'wildcard_tags': '["a","b"]',
             'wildcard_meta': '["v",2,true,7]',
             'missing': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL JSON_EXTRACT path navigation', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT JSON_GROUP_ARRAY(score) AS scores, "
                        "JSON_GROUP_ARRAY(extra) AS extras, "
                        "JSON_GROUP_OBJECT(name, score) AS obj, "
                        "JSON_GROUP_OBJECT(extra, score) AS obj_empty, "
                        "JSON_ARRAY(JSON_GROUP_ARRAY(score)) AS nested_scores, "
                        "JSON_ARRAY(JSON_GROUP_OBJECT(name, score)) AS nested_obj FROM items"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'scores': '[10,20,30]', 'extras': '[null,null,null]',
             'obj': '{"alpha":10,"beta":20,"gamma":30}',
             'obj_empty': '{}',
             'nested_scores': '[[10,20,30]]',
             'nested_obj': '[{"alpha":10,"beta":20,"gamma":30}]'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL JSON_GROUP_ARRAY aggregate', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', malformed, 'SELECT * FROM bad'], capture_output=True)
    if p.returncode == 0 or b'json' not in p.stderr:
        print('FAIL JSON rejection', malformed, p.returncode, p.stderr[:160]); failed += 1
    else:
        js_checks += 1
    def canon_val(v):
        if v is None: raw = b'\x00'
        elif isinstance(v, int): raw = b'\x01' + struct.pack('<q', v)
        else:
            x = v.encode('utf-8'); raw = b'\x03' + struct.pack('<Q', len(x)) + x
        return struct.pack('<I', len(raw)) + raw
    json_sha = hashlib.sha256(open(json_path, 'rb').read()).hexdigest()
    p = subprocess.run([exe, 'sql', json_path, '--evidence',
                        'SELECT id, name, active, score, extra FROM items WHERE id = 2'], capture_output=True)
    try:
        env = json.loads(p.stdout)[0]; e = env['evidence']
        assert env['row']['name'] == 'beta'
        assert e['source']['format'] == 'holo.json.v1' and e['source']['package_id'] == 'items.json'
        assert e['source']['snapshot'] == json_sha and e['source']['file_size'] == os.path.getsize(json_path)
        assert e['table'] == 'items' and e['row_index'] == 1
        assert e['object_id'] == f'holo:json:{json_sha}#row/1'
        assert e['row_hash_basis'] == 'canonical_row_values_v1' and e['primary_key'] is None
        assert e['row_sha256'] == hashlib.sha256(b''.join(canon_val(v) for v in [2, 'beta', 0, 20, None])).hexdigest()
        assert 'row_sha256_of_canonical_row_values' in e['assertions']
        js_checks += 1
    except Exception as exc:
        print('FAIL JSON evidence', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    jsonl_sha = hashlib.sha256(open(jsonl_path, 'rb').read()).hexdigest()
    p = subprocess.run([exe, 'sql', jsonl_path, '--evidence',
                        'SELECT id, label, ok, note FROM rows WHERE id = 3'], capture_output=True)
    try:
        e = json.loads(p.stdout)[0]['evidence']
        assert e['source']['format'] == 'holo.jsonl.v1' and e['source']['snapshot'] == jsonl_sha
        assert e['row_index'] == 2 and e['object_id'] == f'holo:json:{jsonl_sha}#row/2'
        assert e['row_sha256'] == hashlib.sha256(b''.join(canon_val(v) for v in [3, 'three', None, None])).hexdigest()
        js_checks += 1
    except Exception as exc:
        print('FAIL JSONL evidence', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path, '--evidence', '--memory-limit', '1', '--temp-dir', spill_dir,
                        'SELECT id FROM items ORDER BY id DESC LIMIT 5000'], capture_output=True)
    try:
        env = json.loads(p.stdout)
        assert p.returncode == 0 and [x['row']['id'] for x in env] == [3, 2, 1]
        assert [x['evidence']['row_index'] for x in env] == [2, 1, 0]
        assert all(x['evidence']['source']['format'] == 'holo.json.v1' for x in env) and not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL JSON evidence external sort', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path, '--attach', 'r=' + jsonl_path, '--evidence',
                        'SELECT r.label, a.name FROM main.items a JOIN r.rows r ON a.id = r.id ORDER BY a.id'],
                       capture_output=True)
    try:
        out = json.loads(p.stdout)
        assert p.returncode == 0 and [x['row'] for x in out] == [
            {'label': 'one', 'name': 'alpha'}, {'label': 'two', 'name': 'beta'},
            {'label': 'three', 'name': 'gamma'}]
        e = out[0]['evidence']
        assert e['kind'] == 'holo.query.evidence.v1' and e['query_shape'] == 'inner_join'
        assert len(e['sides']) == 2 and e['access']['path'] == 'hash_join'
        s0, s1 = e['sides']
        assert s0['row'] == {'id': 1, 'name': 'alpha', 'active': 1, 'score': 10, 'extra': None}
        assert s1['row'] == {'id': 1, 'label': 'one', 'ok': 1, 'note': None}
        assert s0['evidence']['source']['format'] == 'holo.json.v1' and s0['evidence']['row_index'] == 0
        assert s0['evidence']['source']['snapshot'] == json_sha
        assert s1['evidence']['source']['format'] == 'holo.jsonl.v1' and s1['evidence']['row_index'] == 0
        for i, x in enumerate(out):
            assert [s['evidence']['row_index'] for s in x['evidence']['sides']] == [i, i]
        assert 'sides_from_join_inputs' in e['assertions']
        assert 'join_fulltext_ranges_not_reported' in e['limits']
        js_checks += 1
    except Exception as exc:
        print('FAIL join combination evidence', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path, '--attach', 'r=' + jsonl_path, '--evidence',
                        '--memory-limit', '1', '--temp-dir', spill_dir,
                        'SELECT r.label, a.name FROM main.items a JOIN r.rows r ON a.id = r.id ORDER BY a.id DESC'],
                       capture_output=True)
    try:
        out = json.loads(p.stdout)
        assert p.returncode == 0 and [x['row']['label'] for x in out] == ['three', 'two', 'one']
        assert [[s['evidence']['row_index'] for s in x['evidence']['sides']] for x in out] == [[2, 2], [1, 1], [0, 0]]
        assert not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL join evidence external sort', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    ja = os.path.join(tmp, 'a3.json'); jb = os.path.join(tmp, 'b3.json')
    jc = os.path.join(tmp, 'c3.json'); jd = os.path.join(tmp, 'd3.json')
    json.dump([{'id': 1, 'aid': 10, 'av': 'A1'}, {'id': 2, 'aid': 20, 'av': 'A2'},
               {'id': 3, 'aid': 30, 'av': 'A3'}], open(ja, 'w', encoding='utf-8'))
    json.dump([{'id': 100, 'bid': 10, 'bv': 'B1'}, {'id': 101, 'bid': 20, 'bv': 'B2'},
               {'id': 102, 'bid': 30, 'bv': 'B3'}, {'id': 103, 'bid': 10, 'bv': 'B1x'}],
              open(jb, 'w', encoding='utf-8'))
    json.dump([{'id': 100, 'bid': 100, 'cv': 'C1'}, {'id': 101, 'bid': 101, 'cv': 'C2'},
               {'id': 102, 'bid': 103, 'cv': 'C3'}], open(jc, 'w', encoding='utf-8'))
    json.dump([{'id': 1, 'x': 'D'}], open(jd, 'w', encoding='utf-8'))
    for sql, expected in [
        ("SELECT x.av, y.bv, z.cv FROM main.a3 x JOIN b3.b3 y ON x.aid = y.bid "
         "JOIN c3.c3 z ON y.id = z.bid ORDER BY x.id",
         [{'av': 'A1', 'bv': 'B1', 'cv': 'C1'}, {'av': 'A1', 'bv': 'B1x', 'cv': 'C3'},
          {'av': 'A2', 'bv': 'B2', 'cv': 'C2'}]),
        ("SELECT x.av, y.bv, z.cv FROM main.a3 x JOIN b3.b3 y ON x.aid = y.bid AND y.id > 100 "
         "JOIN c3.c3 z ON y.id = z.bid WHERE z.cv = 'C3' OR x.aid = 20 ORDER BY y.id",
         [{'av': 'A2', 'bv': 'B2', 'cv': 'C2'}, {'av': 'A1', 'bv': 'B1x', 'cv': 'C3'}]),
    ]:
        p = subprocess.run([exe, 'sql', ja, '--attach', 'b3=' + jb, '--attach', 'c3=' + jc, sql],
                           capture_output=True)
        try:
            assert p.returncode == 0 and json.loads(p.stdout) == expected, (p.returncode, p.stderr[:160])
            js_checks += 1
        except Exception as exc:
            print('FAIL three-table join', sql, repr(exc)); failed += 1
    p = subprocess.run([exe, 'sql', ja, '--attach', 'b3=' + jb, '--attach', 'c3=' + jc, '--attach', 'd3=' + jd,
                        "SELECT x.av, y.bv, z.cv, d.x AS dx FROM main.a3 x JOIN b3.b3 y ON x.aid = y.bid "
                        "JOIN c3.c3 z ON y.id = z.bid JOIN d3.d3 d ON d.id = x.id "
                        "WHERE d.x = 'D' AND z.cv <> 'C2' ORDER BY y.id"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'av': 'A1', 'bv': 'B1', 'cv': 'C1', 'dx': 'D'},
            {'av': 'A1', 'bv': 'B1x', 'cv': 'C3', 'dx': 'D'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL four-table join', repr(exc), p.stdout[:240], p.stderr[:160]); failed += 1
    ma = os.path.join(tmp, 'a4.csv'); mb = os.path.join(tmp, 'b4.csv')
    mc = os.path.join(tmp, 'c4.csv'); md = os.path.join(tmp, 'd4.csv')
    open(ma, 'w', encoding='utf-8').write(
        'id,aid\n' + ''.join(f'{i},{i % 50}\n' for i in range(1, 201)))
    open(mb, 'w', encoding='utf-8').write(
        'id,bid\n' + ''.join(f'{1000 + i},{i % 50}\n' for i in range(1, 201)))
    open(mc, 'w', encoding='utf-8').write('bid,cv\n0,z\n1001,one\n')
    open(md, 'w', encoding='utf-8').write('id,dx\n1,D\n999,X\n')
    p = subprocess.run([exe, 'sql', ma, '--attach', 'b4=' + mb, '--attach', 'c4=' + mc,
                        '--temp-dir', spill_dir, '--hash-memory-limit', '2048',
                        "SELECT x.id AS aid, y.id AS bid, z.cv FROM main.a4 x "
                        "JOIN b4.b4 y ON x.aid = y.bid JOIN c4.c4 z ON y.id = z.bid "
                        "ORDER BY x.id"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'aid': '1', 'bid': '1001', 'cv': 'one'},
            {'aid': '101', 'bid': '1001', 'cv': 'one'},
            {'aid': '151', 'bid': '1001', 'cv': 'one'},
            {'aid': '51', 'bid': '1001', 'cv': 'one'}] and not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL three-table first-JOIN spill', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    p = subprocess.run([exe, 'sql', ma, '--attach', 'b4=' + mb, '--attach', 'c4=' + mc,
                        '--attach', 'd4=' + md, '--temp-dir', spill_dir,
                        '--hash-memory-limit', '4096',
                        "SELECT x.id AS aid, y.id AS bid, z.cv, d.dx FROM main.a4 x "
                        "JOIN b4.b4 y ON x.aid = y.bid JOIN c4.c4 z ON y.id = z.bid "
                        "JOIN d4.d4 d ON d.id = x.id ORDER BY x.id"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'aid': '1', 'bid': '1001', 'cv': 'one', 'dx': 'D'}] and not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL four-table first-JOIN spill', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    p = subprocess.run([exe, 'sql', ma, '--attach', 'b4=' + mb, '--attach', 'c4=' + mc,
                        '--temp-dir', spill_dir, '--hash-memory-limit', '2048',
                        "SELECT y.id AS bid, COUNT(*) AS n FROM main.a4 x "
                        "JOIN b4.b4 y ON x.aid = y.bid JOIN c4.c4 z ON y.id = z.bid "
                        "GROUP BY y.id ORDER BY y.id"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'bid': '1001', 'n': 4}] and not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL grouped three-table first-JOIN spill', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    ta = os.path.join(tmp, 'a5.csv'); tb = os.path.join(tmp, 'b5.csv')
    tc = os.path.join(tmp, 'c5.csv'); td = os.path.join(tmp, 'd5.csv')
    open(ta, 'w', encoding='utf-8').write(
        'id,aid\n' + ''.join(f'{i},1\n' for i in range(1, 11)))
    open(tb, 'w', encoding='utf-8').write(
        'id,bid\n' + ''.join(f'{1000 + i},1\n' for i in range(1, 101)))
    open(tc, 'w', encoding='utf-8').write(
        'id,cv\n' + ''.join(f'{1000 + i},x\n' for i in range(1, 101)))
    open(td, 'w', encoding='utf-8').write('id,dx\n1,D\n9,X\n')
    q3 = ("SELECT x.id AS aid, y.id AS bid, z.id AS cid FROM main.a5 x "
          "JOIN b5.b5 y ON x.aid = y.bid JOIN c5.c5 z ON y.id = z.id "
          "ORDER BY x.id, y.id, z.id")
    q4 = ("SELECT x.id AS aid, y.id AS bid, z.id AS cid, d.dx FROM main.a5 x "
          "JOIN b5.b5 y ON x.aid = y.bid JOIN c5.c5 z ON y.id = z.id "
          "JOIN d5.d5 d ON d.id = x.id WHERE d.dx = 'D' "
          "ORDER BY x.id, y.id, z.id")
    run3 = [exe, 'sql', ta, '--attach', 'b5=' + tb, '--attach', 'c5=' + tc]
    base3 = subprocess.run(run3 + [q3], capture_output=True)
    p = subprocess.run(run3 + ['--hash-memory-limit', '2000', q3], capture_output=True)
    try:
        rows = json.loads(p.stdout)
        assert p.returncode == 0 and p.stdout == base3.stdout and len(rows) == 1000
        js_checks += 1
    except Exception as exc:
        print('FAIL three-table third-JOIN chunking', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    run4 = run3 + ['--attach', 'd5=' + td]
    base4 = subprocess.run(run4 + [q4], capture_output=True)
    p = subprocess.run(run4 + ['--hash-memory-limit', '2000', q4], capture_output=True)
    try:
        rows = json.loads(p.stdout)
        assert p.returncode == 0 and p.stdout == base4.stdout and len(rows) == 100
        js_checks += 1
    except Exception as exc:
        print('FAIL four-table third-JOIN chunking', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    p = subprocess.run(run3 + ['--temp-dir', spill_dir, '--hash-memory-limit', '3000', q3],
                       capture_output=True)
    try:
        assert p.returncode == 0 and p.stdout == base3.stdout and not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL third-JOIN chunking with temp dir', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    qg = ("SELECT y.id AS bid, COUNT(*) AS n FROM main.a5 x "
          "JOIN b5.b5 y ON x.aid = y.bid JOIN c5.c5 z ON y.id = z.id "
          "GROUP BY y.id ORDER BY y.id")
    baseg = subprocess.run(run3 + [qg], capture_output=True)
    p = subprocess.run(run3 + ['--temp-dir', spill_dir, '--hash-memory-limit', '3000', qg],
                       capture_output=True)
    try:
        rows = json.loads(p.stdout)
        assert p.returncode == 0 and p.stdout == baseg.stdout and len(rows) == 100
        assert all(r['n'] == 10 for r in rows) and not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL grouped third-JOIN chunking with GROUP BY spill', repr(exc),
              p.stdout[:300], p.stderr[:200]); failed += 1
    te = os.path.join(tmp, 'c6.csv'); tf = os.path.join(tmp, 'd6.csv')
    open(te, 'w', encoding='utf-8').write('id,cv\n1001,x\n1002,y\n')
    open(tf, 'w', encoding='utf-8').write(
        'id,dx\n' + ''.join(f"{i},{'D' if i <= 10 else 'X'}\n" for i in range(1, 101)))
    q6 = ("SELECT x.id AS aid, y.id AS bid, z.id AS cid, d.dx FROM main.a5 x "
          "JOIN b5.b5 y ON x.aid = y.bid JOIN c6.c6 z ON y.id = z.id "
          "JOIN d6.d6 d ON d.id = x.id ORDER BY x.id, y.id, z.id")
    run6 = [exe, 'sql', ta, '--attach', 'b5=' + tb, '--attach', 'c6=' + te,
            '--attach', 'd6=' + tf]
    base6 = subprocess.run(run6 + [q6], capture_output=True)
    p = subprocess.run(run6 + ['--hash-memory-limit', '2000', q6], capture_output=True)
    try:
        rows = json.loads(p.stdout)
        assert p.returncode == 0 and p.stdout == base6.stdout and len(rows) == 20
        js_checks += 1
    except Exception as exc:
        print('FAIL fourth-JOIN chunking (large D)', repr(exc), p.stdout[:300], p.stderr[:200]); failed += 1
    tg = os.path.join(tmp, 'c7.csv')
    open(tg, 'w', encoding='utf-8').write(
        'id,cv\n' + ''.join(f'{1000 + i},x\n' for i in range(1, 101)))
    q7 = ("SELECT x.id AS aid, y.id AS bid, z.id AS cid FROM main.a4 x "
          "JOIN b4.b4 y ON x.aid = y.bid JOIN c7.c7 z ON y.id = z.id "
          "ORDER BY x.id, y.id, z.id")
    run7 = [exe, 'sql', ma, '--attach', 'b4=' + mb, '--attach', 'c7=' + tg]
    base7 = subprocess.run(run7 + [q7], capture_output=True)
    p = subprocess.run(run7 + ['--temp-dir', spill_dir, '--hash-memory-limit', '3000', q7],
                       capture_output=True)
    try:
        rows = json.loads(p.stdout)
        assert p.returncode == 0 and p.stdout == base7.stdout and len(rows) == 400
        assert not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL spilled first JOIN + third-JOIN chunking', repr(exc),
              p.stdout[:300], p.stderr[:200]); failed += 1
    th = os.path.join(tmp, 'c8.csv'); ti = os.path.join(tmp, 'd8.csv')
    open(th, 'w', encoding='utf-8').write('id,cv\n1001,x\n1002,y\n')
    open(ti, 'w', encoding='utf-8').write(
        'id,dx\n' + ''.join(f"{i},{'D' if i <= 100 else 'X'}\n" for i in range(1, 201)))
    q8 = ("SELECT x.id AS aid, y.id AS bid, z.id AS cid, d.dx FROM main.a4 x "
          "JOIN b4.b4 y ON x.aid = y.bid JOIN c8.c8 z ON y.id = z.id "
          "JOIN d8.d8 d ON d.id = x.id ORDER BY x.id, y.id, z.id")
    run8 = [exe, 'sql', ma, '--attach', 'b4=' + mb, '--attach', 'c8=' + th,
            '--attach', 'd8=' + ti]
    base8 = subprocess.run(run8 + [q8], capture_output=True)
    p = subprocess.run(run8 + ['--temp-dir', spill_dir, '--hash-memory-limit', '2000', q8],
                       capture_output=True)
    try:
        rows = json.loads(p.stdout)
        assert p.returncode == 0 and p.stdout == base8.stdout and len(rows) == 8
        assert not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL spilled first JOIN + fourth-JOIN chunking', repr(exc),
              p.stdout[:300], p.stderr[:200]); failed += 1
    p = subprocess.run([exe, 'sql', ja, '--attach', 'b3=' + jb, '--attach', 'c3=' + jc, '--attach', 'd3=' + jd,
                        '--evidence', '--memory-limit', '1', '--temp-dir', spill_dir,
                        "SELECT x.av, y.bv, z.cv, d.x AS dx FROM main.a3 x JOIN b3.b3 y ON x.aid = y.bid "
                        "JOIN c3.c3 z ON y.id = z.bid JOIN d3.d3 d ON d.id = x.id ORDER BY x.id"],
                       capture_output=True)
    try:
        out = json.loads(p.stdout)
        assert p.returncode == 0 and not os.listdir(spill_dir)
        assert [x['row'] for x in out] == [
            {'av': 'A1', 'bv': 'B1', 'cv': 'C1', 'dx': 'D'},
            {'av': 'A1', 'bv': 'B1x', 'cv': 'C3', 'dx': 'D'}]
        assert [[s['evidence']['row_index'] for s in x['evidence']['sides']] for x in out] == [
            [0, 0, 0, 0], [0, 3, 2, 0]]
        assert all(len(x['evidence']['sides']) == 4 and
                   [s['evidence']['source']['format'] for s in x['evidence']['sides']] == ['holo.json.v1'] * 4
                   for x in out)
        js_checks += 1
    except Exception as exc:
        print('FAIL four-table join combination evidence', repr(exc), p.stdout[:240], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', ja, '--attach', 'b3=' + jb, '--attach', 'c3=' + jc, '--attach', 'd3=' + jd,
                        '--attach', 'e3=' + jd,
                        "SELECT x.av FROM main.a3 x JOIN b3.b3 y ON x.aid = y.bid "
                        "JOIN c3.c3 z ON y.id = z.bid JOIN d3.d3 d ON d.id = x.id "
                        "JOIN e3.d3 e ON e.id = x.id"], capture_output=True)
    if p.returncode == 0 or b'at most three JOINs' not in p.stderr:
        print('FAIL five-table join rejection', p.returncode, p.stderr[:160]); failed += 1
    else:
        js_checks += 1
    p = subprocess.run([exe, 'sql', ja, '--attach', 'b3=' + jb, '--attach', 'c3=' + jc,
                        '--evidence', '--memory-limit', '1', '--temp-dir', spill_dir,
                        "SELECT x.av, y.bv, z.cv FROM main.a3 x JOIN b3.b3 y ON x.aid = y.bid "
                        "JOIN c3.c3 z ON y.id = z.bid ORDER BY x.id"], capture_output=True)
    try:
        out = json.loads(p.stdout)
        assert p.returncode == 0 and len(out) == 3 and not os.listdir(spill_dir)
        assert [x['evidence']['query_shape'] for x in out] == ['inner_join'] * 3
        assert [[s['evidence']['row_index'] for s in x['evidence']['sides']] for x in out] == [
            [0, 0, 0], [0, 3, 2], [1, 1, 1]]
        assert all(len(x['evidence']['sides']) == 3 and
                   [s['evidence']['source']['format'] for s in x['evidence']['sides']] == ['holo.json.v1'] * 3
                   for x in out)
        assert [x['evidence']['sides'][2]['row']['cv'] for x in out] == ['C1', 'C3', 'C2']
        js_checks += 1
    except Exception as exc:
        print('FAIL three-table join combination evidence', repr(exc), p.stdout[:240], p.stderr[:160]); failed += 1
    for extra, sql in [
        (['--attach', 'b3=' + jb],
         "SELECT x.av, y.bv FROM main.a3 x JOIN b3.b3 y ON x.aid = y.bid"),
        (['--attach', 'b3=' + jb, '--attach', 'c3=' + jc],
         "SELECT x.av, y.bv, z.cv FROM main.a3 x JOIN b3.b3 y ON x.aid = y.bid "
         "JOIN c3.c3 z ON y.id = z.bid"),
    ]:
        p = subprocess.run([exe, 'sql', ja, *extra, '--hash-memory-limit', '1', sql], capture_output=True)
        if p.returncode == 0 or b'JOIN hash state exceeded --hash-memory-limit' not in p.stderr:
            print('FAIL JOIN hash budget', sql, p.returncode, p.stderr[:160]); failed += 1
        else:
            js_checks += 1
    p = subprocess.run([exe, 'sql', json_path, '--attach', 'r=' + jsonl_path, '--evidence',
                        'SELECT DISTINCT r.label FROM main.items a JOIN r.rows r ON a.id = r.id'], capture_output=True)
    if p.returncode == 0 or b'no DISTINCT on JOIN' not in p.stderr:
        print('FAIL join evidence DISTINCT rejection', p.returncode, p.stderr[:160]); failed += 1
    else:
        js_checks += 1
    p = subprocess.run([exe, 'sql', json_path, '--hash-memory-limit', '1',
                        'SELECT id, COUNT(*) AS n FROM items GROUP BY id'], capture_output=True)
    if p.returncode == 0 or b'GROUP BY hash state exceeded --hash-memory-limit' not in p.stderr:
        print('FAIL GROUP BY hash budget', p.returncode, p.stderr[:160]); failed += 1
    else:
        js_checks += 1
    p = subprocess.run([exe, 'sql', json_path, '--hash-memory-limit', '1',
                        'SELECT DISTINCT name FROM items'], capture_output=True)
    if p.returncode == 0 or b'DISTINCT result exceeded --hash-memory-limit' not in p.stderr:
        print('FAIL DISTINCT hash budget', p.returncode, p.stderr[:160]); failed += 1
    else:
        js_checks += 1
    a = subprocess.run([exe, 'sql', json_path, 'SELECT DISTINCT name FROM items'], capture_output=True)
    b = subprocess.run([exe, 'sql', json_path, '--temp-dir', spill_dir, '--memory-limit', '1',
                        'SELECT DISTINCT name FROM items'], capture_output=True)
    try:
        ra = sorted(json.loads(a.stdout), key=lambda x: str(x['name']))
        rb = sorted(json.loads(b.stdout), key=lambda x: str(x['name']))
        assert a.returncode == 0 and b.returncode == 0 and ra == rb and not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL external DISTINCT spill', repr(exc), b.stdout[:200], b.stderr[:160]); failed += 1
    sql = "SELECT DISTINCT category FROM items ORDER BY category"
    a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir, '--memory-limit', '1', sql],
                       capture_output=True)
    try:
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert json.loads(b.stdout) == [{'category': None}, {'category': 'fruit'},
                                        {'category': 'veg'}, {'category': '中文'}]
        assert not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL external DISTINCT ORDER BY spill', repr(exc), b.stdout[:200], b.stderr[:160]); failed += 1
    sql = "SELECT DISTINCT category FROM items ORDER BY category DESC LIMIT 2 OFFSET 1"
    a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir, '--memory-limit', '1', sql],
                       capture_output=True)
    try:
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert json.loads(b.stdout) == [{'category': 'veg'}, {'category': 'fruit'}]
        assert not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL external DISTINCT ORDER BY LIMIT/OFFSET', repr(exc), b.stdout[:200], b.stderr[:160]); failed += 1
    many_path = os.path.join(tmp, 'many.json')
    json.dump([{'v': i % 200} for i in range(500)], open(many_path, 'w', encoding='utf-8'))
    sql = "SELECT DISTINCT v FROM many ORDER BY v DESC"
    a = subprocess.run([exe, 'sql', many_path, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', many_path, '--temp-dir', spill_dir, '--memory-limit', '1', sql],
                       capture_output=True)
    try:
        out = json.loads(b.stdout)
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert [x['v'] for x in out] == list(range(199, -1, -1)) and not os.listdir(spill_dir)
        js_checks += 1
    except Exception as exc:
        print('FAIL multi-pass external DISTINCT merge', repr(exc), b.stdout[:160], b.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path, '--hash-memory-limit', '1',
                        'SELECT id FROM items ORDER BY id LIMIT 2'], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'id': 1}, {'id': 2}]
        js_checks += 1
    except Exception as exc:
        print('FAIL hash budget only affects hash state', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        'SELECT COUNT(DISTINCT name) AS n, SUM(DISTINCT id) AS s FROM items'], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'n': 3, 's': 6}]
        js_checks += 1
    except Exception as exc:
        print('FAIL aggregate DISTINCT baseline', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path, '--hash-memory-limit', '1',
                        'SELECT COUNT(DISTINCT name) AS n FROM items'], capture_output=True)
    if p.returncode == 0 or b'aggregate DISTINCT state exceeded --hash-memory-limit' not in p.stderr:
        print('FAIL aggregate DISTINCT hash budget', p.returncode, p.stderr[:160]); failed += 1
    else:
        js_checks += 1
    # ---- partitioned GROUP BY spill (explicit hash budget + temp-dir) ----
    grp_checks = 0
    grp_cases = [
        ("SELECT category, COUNT(*) AS n, SUM(qty) AS q, AVG(qty) AS a, "
         "MIN(price) AS lo, MAX(price) AS hi FROM items GROUP BY category "
         "ORDER BY category", '1500'),
        ("SELECT category, COUNT(DISTINCT name) AS d, "
         "GROUP_CONCAT(DISTINCT name) AS g FROM items GROUP BY category "
         "ORDER BY category", '1500'),
        ("SELECT k, COUNT(*) AS n, GROUP_CONCAT(v) AS g FROM nullkey "
         "GROUP BY k ORDER BY k", '900'),
        ("SELECT price, COUNT(*) AS n FROM items GROUP BY price ORDER BY price", '1500'),
        ("SELECT category, COUNT(*) AS n FROM items GROUP BY category "
         "HAVING COUNT(*) > 1 ORDER BY n DESC, category LIMIT 2 OFFSET 1", '900'),
        ("SELECT o.buyer, COUNT(*) AS n, SUM(i.qty) AS q FROM items i "
         "JOIN orders o ON i.id = o.item_id GROUP BY o.buyer ORDER BY o.buyer", '1800'),
        ("SELECT v, COUNT(*) AS n FROM empty_t GROUP BY v ORDER BY v", '900'),
    ]
    for sql, lim in grp_cases:
        a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
        b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                            '--hash-memory-limit', lim, sql], capture_output=True)
        try:
            assert a.returncode == 0 and b.returncode == 0
            assert a.stdout == b.stdout and not os.listdir(spill_dir)
            grp_checks += 1
        except Exception as exc:
            print('FAIL GROUP BY spill', sql, repr(exc), b.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--hash-memory-limit', '900',
                        'SELECT category, COUNT(*) FROM items GROUP BY category'],
                       capture_output=True)
    if p.returncode == 0 or b'GROUP BY hash state exceeded --hash-memory-limit' not in p.stderr:
        print('FAIL GROUP BY spill budget trigger', p.returncode, p.stderr[:160]); failed += 1
    else:
        grp_checks += 1
    p = subprocess.run([exe, 'sql', bundle, '--hash-memory-limit', '1800',
                        "SELECT o.buyer, COUNT(*) AS n, SUM(i.qty) AS q FROM items i "
                        "JOIN orders o ON i.id = o.item_id GROUP BY o.buyer ORDER BY o.buyer"],
                       capture_output=True)
    if p.returncode == 0 or b'GROUP BY hash state exceeded --hash-memory-limit' not in p.stderr:
        print('FAIL JOIN+GROUP spill budget trigger', p.returncode, p.stderr[:160]); failed += 1
    else:
        grp_checks += 1
    # Without ORDER BY, spilled GROUP BY may emit groups in partition order;
    # compare the result multiset and verify no temp files remain.
    sql = "SELECT category, COUNT(*) AS n FROM items GROUP BY category"
    a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--hash-memory-limit', '900', sql], capture_output=True)
    try:
        ra = sorted(json.loads(a.stdout), key=lambda x: json.dumps(x, sort_keys=True))
        rb = sorted(json.loads(b.stdout), key=lambda x: json.dumps(x, sort_keys=True))
        assert a.returncode == 0 and b.returncode == 0 and ra == rb
        assert not os.listdir(spill_dir)
        grp_checks += 1
    except Exception as exc:
        print('FAIL GROUP BY spill unordered', repr(exc), b.stderr[:160]); failed += 1
    # High-cardinality grouping also exercises sort-buffer spilling of the
    # emitted group rows, recursive hash partitioning, and multi-pass merge.
    many_groups_path = os.path.join(tmp, 'many_groups.json')
    json.dump([{'g': i % 200, 'id': i} for i in range(500)],
              open(many_groups_path, 'w', encoding='utf-8'))
    sql = "SELECT g, COUNT(*) AS n, SUM(id) AS s FROM many_groups GROUP BY g ORDER BY g"
    a = subprocess.run([exe, 'sql', many_groups_path, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', many_groups_path, '--temp-dir', spill_dir,
                        '--memory-limit', '1', '--hash-memory-limit', '600', sql],
                       capture_output=True)
    try:
        out = json.loads(b.stdout)
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert len(out) == 200 and not os.listdir(spill_dir)
        grp_checks += 1
    except Exception as exc:
        print('FAIL GROUP BY spill high-cardinality', repr(exc), b.stderr[:160]); failed += 1
    # A budget too small for even one group is an explicit error, not a silent
    # wrong answer, and must remove all temporary files.
    p = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--hash-memory-limit', '1',
                        'SELECT category, COUNT(*) FROM items GROUP BY category'],
                       capture_output=True)
    if p.returncode == 0 or b'GROUP BY partition still exceeds --hash-memory-limit' not in p.stderr \
            or os.listdir(spill_dir):
        print('FAIL GROUP BY spill too-small budget', p.returncode, p.stderr[:160],
              os.listdir(spill_dir)); failed += 1
    else:
        grp_checks += 1
    # Consumer cancellation releases the sorter and spill files.
    p = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--hash-memory-limit', '900', '--abort-after', '1',
                        'SELECT category, COUNT(*) FROM items GROUP BY category '
                        'ORDER BY category'], capture_output=True)
    if p.returncode == 0 or b'cancelled by consumer' not in p.stderr or os.listdir(spill_dir):
        print('FAIL GROUP BY spill cancellation', p.returncode, p.stderr[:160],
              os.listdir(spill_dir)); failed += 1
    else:
        grp_checks += 1
    # Aggregated SELECT DISTINCT with an explicit temp dir uses the external
    # sorter for both ordering and adjacent deduplication; no result key-set is
    # needed.  Without ORDER BY only the result multiset is defined.
    sql = "SELECT DISTINCT COUNT(*) AS n FROM items GROUP BY category ORDER BY n"
    a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--memory-limit', '1', sql], capture_output=True)
    try:
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert json.loads(b.stdout) == [{'n': 1}, {'n': 2}, {'n': 4}]
        assert not os.listdir(spill_dir)
        grp_checks += 1
    except Exception as exc:
        print('FAIL aggregated DISTINCT ORDER BY spill', repr(exc),
              b.stderr[:160]); failed += 1
    sql = "SELECT DISTINCT COUNT(*) AS n FROM items GROUP BY category ORDER BY n DESC LIMIT 2 OFFSET 1"
    a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--memory-limit', '1', sql], capture_output=True)
    try:
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert json.loads(b.stdout) == [{'n': 2}, {'n': 1}]
        assert not os.listdir(spill_dir)
        grp_checks += 1
    except Exception as exc:
        print('FAIL aggregated DISTINCT spill LIMIT/OFFSET', repr(exc),
              b.stderr[:160]); failed += 1
    sql = "SELECT DISTINCT COUNT(*) AS n FROM items GROUP BY category"
    a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--memory-limit', '1', sql], capture_output=True)
    try:
        ra = sorted(json.loads(a.stdout), key=lambda x: x['n'])
        rb = sorted(json.loads(b.stdout), key=lambda x: x['n'])
        assert a.returncode == 0 and b.returncode == 0 and ra == rb
        assert rb == [{'n': 1}, {'n': 2}, {'n': 4}] and not os.listdir(spill_dir)
        grp_checks += 1
    except Exception as exc:
        print('FAIL aggregated DISTINCT spill unordered', repr(exc),
              b.stderr[:160]); failed += 1
    sql = "SELECT DISTINCT COUNT(*) AS n FROM items GROUP BY category ORDER BY MIN(id)"
    a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--memory-limit', '1', sql], capture_output=True)
    try:
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert not os.listdir(spill_dir)
        grp_checks += 1
    except Exception as exc:
        print('FAIL aggregated DISTINCT non-projected ORDER BY fallback', repr(exc),
              b.stderr[:160]); failed += 1
    sql = ("SELECT DISTINCT g % 50 AS bucket, COUNT(*) AS n FROM many_groups "
           "GROUP BY g ORDER BY bucket, n")
    a = subprocess.run([exe, 'sql', many_groups_path, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', many_groups_path, '--temp-dir', spill_dir,
                        '--memory-limit', '1', sql], capture_output=True)
    try:
        out = json.loads(b.stdout)
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert len(out) == 100 and not os.listdir(spill_dir)
        grp_checks += 1
    except Exception as exc:
        print('FAIL aggregated DISTINCT spill duplicates', repr(exc),
              b.stderr[:160]); failed += 1
    # ---- partitioned two-table JOIN build spill ----
    join_spill_checks = 0
    join_sql = ("SELECT i.id, o.buyer, i.name FROM items i JOIN orders o "
                "ON i.id = o.item_id ORDER BY i.id, o.order_id")
    a = subprocess.run([exe, 'sql', bundle, join_sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--hash-memory-limit', '500', join_sql], capture_output=True)
    try:
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert json.loads(b.stdout) == [
            {'id': 1, 'buyer': 'alice', 'name': 'apple'},
            {'id': 1, 'buyer': 'bob', 'name': 'apple'},
            {'id': 2, 'buyer': 'alice', 'name': 'banana'},
            {'id': 4, 'buyer': 'carol', 'name': ''}]
        assert not os.listdir(spill_dir)
        join_spill_checks += 1
    except Exception as exc:
        print('FAIL JOIN spill basic', repr(exc), b.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--hash-memory-limit', '500', join_sql],
                       capture_output=True)
    if p.returncode == 0 or b'JOIN hash state exceeded --hash-memory-limit' not in p.stderr:
        print('FAIL JOIN spill budget trigger', p.returncode, p.stderr[:160]); failed += 1
    else:
        join_spill_checks += 1
    for sql in [
        ("SELECT i.id, o.order_id, o.buyer FROM items i JOIN orders o "
         "ON i.id = o.item_id AND o.qty > 1 WHERE i.category = 'fruit' "
         "AND o.buyer != 'nobody' ORDER BY i.id, o.order_id"),
        ("SELECT i.id, o.buyer FROM items i JOIN orders o ON i.id = o.item_id "
         "ORDER BY i.id, o.order_id LIMIT 2 OFFSET 1"),
    ]:
        a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
        b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                            '--hash-memory-limit', '500', sql], capture_output=True)
        try:
            assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
            assert not os.listdir(spill_dir)
            join_spill_checks += 1
        except Exception as exc:
            print('FAIL JOIN spill residual/LIMIT', sql, repr(exc),
                  b.stderr[:160]); failed += 1
    # JOIN build spill and GROUP BY input spill cooperate on the same query:
    # if the JOIN partition needs the shared budget, the already-recorded
    # group state is dropped to spill replay and JOIN partition splitting
    # continues.  These budgets cover both spills at once (800-1500 bytes).
    join_group_sql = ("SELECT o.buyer, COUNT(*) AS n, SUM(i.qty) AS q FROM items i "
                      "JOIN orders o ON i.id = o.item_id GROUP BY o.buyer ORDER BY o.buyer")
    for lim in ('800', '1200', '1500'):
        a = subprocess.run([exe, 'sql', bundle, join_group_sql], capture_output=True)
        b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                            '--hash-memory-limit', lim, join_group_sql], capture_output=True)
        try:
            assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
            assert json.loads(b.stdout) == [
                {'buyer': 'alice', 'n': 2, 'q': 30},
                {'buyer': 'bob', 'n': 1, 'q': 10},
                {'buyer': 'carol', 'n': 1, 'q': 5}]
            assert not os.listdir(spill_dir)
            join_spill_checks += 1
        except Exception as exc:
            print('FAIL JOIN+GROUP spill coexistence', lim, repr(exc),
                  b.stderr[:160]); failed += 1
    # Same-key skew: when one hash bucket cannot fit even after splitting, the
    # JOIN falls back to bounded build chunks and re-reads that probe partition.
    for sql, lim in [
        ("SELECT i.id, o.buyer, i.name FROM items i JOIN orders o "
         "ON i.id = o.item_id ORDER BY i.id, o.order_id", '300'),
        ("SELECT a.id AS aid, b.id AS bid FROM items a JOIN items b "
         "ON a.category = b.category WHERE a.id <= b.id ORDER BY a.id, b.id", '500'),
    ]:
        a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
        b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                            '--hash-memory-limit', lim, sql], capture_output=True)
        try:
            assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
            assert len(json.loads(b.stdout)) in (4, 12) and not os.listdir(spill_dir)
            join_spill_checks += 1
        except Exception as exc:
            print('FAIL JOIN spill same-key skew chunk', lim, repr(exc),
                  b.stderr[:160]); failed += 1
    sql = ("SELECT DISTINCT o.buyer FROM items i JOIN orders o ON i.id = o.item_id "
           "ORDER BY o.buyer")
    a = subprocess.run([exe, 'sql', bundle, sql], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--hash-memory-limit', '500', '--memory-limit', '1', sql],
                       capture_output=True)
    try:
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert json.loads(b.stdout) == [{'buyer': 'alice'}, {'buyer': 'bob'},
                                        {'buyer': 'carol'}]
        assert not os.listdir(spill_dir)
        join_spill_checks += 1
    except Exception as exc:
        print('FAIL JOIN spill + external DISTINCT', repr(exc),
              b.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--hash-memory-limit', '1', join_sql], capture_output=True)
    if p.returncode == 0 or b'too small for one build row' not in p.stderr \
            or os.listdir(spill_dir):
        print('FAIL JOIN spill too-small budget', p.returncode, p.stderr[:160],
              os.listdir(spill_dir)); failed += 1
    else:
        join_spill_checks += 1
    p = subprocess.run([exe, 'sql', bundle, '--temp-dir', spill_dir,
                        '--hash-memory-limit', '500', '--abort-after', '1',
                        join_sql], capture_output=True)
    if p.returncode == 0 or b'cancelled by consumer' not in p.stderr or os.listdir(spill_dir):
        print('FAIL JOIN spill cancellation', p.returncode, p.stderr[:160],
              os.listdir(spill_dir)); failed += 1
    else:
        join_spill_checks += 1
    # High-cardinality CSV join across an attached source forces multiple
    # hash partitions and recursive splitting at a small budget.
    join_a_path = os.path.join(tmp, 'join_a.csv')
    join_b_path = os.path.join(tmp, 'join_b.csv')
    with open(join_a_path, 'w', encoding='utf-8', newline='') as f:
        f.write('k,aid,av\n')
        for i in range(600):
            f.write(f'{i % 300},{i},{"a" * (i % 23)}\n')
    with open(join_b_path, 'w', encoding='utf-8', newline='') as f:
        f.write('k,bid,bv\n')
        for i in range(300):
            f.write(f'{i},{i * 1000},{"b" * (i % 17)}\n')
    sql = ("SELECT b.k, a.aid, a.av, b.bv FROM main.join_a a JOIN bb.join_b b ON a.k = b.k "
           "WHERE a.aid % 3 = 0 ORDER BY b.k, a.aid")
    base = [exe, 'sql', join_a_path, '--attach', 'bb=' + join_b_path]
    a = subprocess.run([*base, sql], capture_output=True)
    b = subprocess.run([*base, '--temp-dir', spill_dir, '--hash-memory-limit', '700',
                        sql], capture_output=True)
    try:
        out = json.loads(b.stdout)
        assert a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout
        assert len(out) == 200 and not os.listdir(spill_dir)
        join_spill_checks += 1
    except Exception as exc:
        print('FAIL JOIN spill high-cardinality CSV', repr(exc),
              b.stderr[:160]); failed += 1
    p = subprocess.run([*base, '--hash-memory-limit', '700', sql], capture_output=True)
    if p.returncode == 0 or b'JOIN hash state exceeded --hash-memory-limit' not in p.stderr:
        print('FAIL JOIN spill CSV budget trigger', p.returncode, p.stderr[:160]); failed += 1
    else:
        join_spill_checks += 1
    p = subprocess.run([exe, 'sql', bundle,
                        "SELECT i.id, o.buyer FROM items i JOIN orders o ON i.id = o.item_id "
                        "WHERE i.id = 1 ORDER BY o.order_id"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'id': 1, 'buyer': 'alice'}, {'id': 1, 'buyer': 'bob'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL JOIN probe hidx1 result', repr(exc), p.stderr[:160]); failed += 1
    for sql, expected in [
        ("SELECT id, CAST(id AS TEXT) AS tid, CAST(id AS REAL) AS rid, "
         "CASE WHEN id = 1 THEN 'one' WHEN id = 2 THEN 'two' ELSE 'many' END AS label "
         "FROM items ORDER BY id",
         [{'id': 1, 'tid': '1', 'rid': 1, 'label': 'one'},
          {'id': 2, 'tid': '2', 'rid': 2, 'label': 'two'},
          {'id': 3, 'tid': '3', 'rid': 3, 'label': 'many'}]),
        ("SELECT CAST('12abc' AS INTEGER) AS i, CAST('12.5' AS REAL) AS r, "
         "CAST(12 AS TEXT) AS t, CAST('12' AS NUMERIC) AS n, "
         "CASE WHEN 1 = 0 THEN 'x' ELSE 7 END AS c, CAST(NULL AS TEXT) AS z FROM items LIMIT 1",
         [{'i': 12, 'r': 12.5, 't': '12', 'n': 12, 'c': 7, 'z': None}]),
        ("SELECT CASE WHEN id > 1 THEN 'big' ELSE 'small' END AS sz, COUNT(*) AS n "
         "FROM items GROUP BY CASE WHEN id > 1 THEN 'big' ELSE 'small' END ORDER BY sz",
         [{'sz': 'big', 'n': 2}, {'sz': 'small', 'n': 1}]),
    ]:
        p = subprocess.run([exe, 'sql', json_path, sql], capture_output=True)
        try:
            assert p.returncode == 0 and json.loads(p.stdout) == expected, (p.returncode, p.stderr[:160])
            js_checks += 1
        except Exception as exc:
            print('FAIL CASE/CAST expression', sql, repr(exc)); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT id, CASE id WHEN 1 THEN 'one' WHEN 2 THEN 'two' ELSE 'many' END AS label, "
                        "IIF(id = 2, 'yes', 'no') AS ii, IF(id = 3, 'last', 'other') AS iff, "
                        "NULLIF(id, 2) AS ni FROM items ORDER BY id"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'id': 1, 'label': 'one', 'ii': 'no', 'iff': 'other', 'ni': 1},
            {'id': 2, 'label': 'two', 'ii': 'yes', 'iff': 'other', 'ni': None},
            {'id': 3, 'label': 'many', 'ii': 'no', 'iff': 'last', 'ni': 3}]
        js_checks += 1
    except Exception as exc:
        print('FAIL simple CASE / IIF / NULLIF', repr(exc), p.stderr[:160]); failed += 1
    for sql, token in [("SELECT CASE id THEN 'a' END FROM items", b'expected WHEN in CASE'),
                       ("SELECT CAST(id AS DATE) FROM items", b'unsupported CAST target')]:
        p = subprocess.run([exe, 'sql', json_path, sql], capture_output=True)
        if p.returncode == 0 or token not in p.stderr:
            print('FAIL CASE/CAST rejection', sql, p.returncode, p.stderr[:160]); failed += 1
        else:
            js_checks += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT REPLACE('a-b-a','a','x') AS r, REPLACE('abc','','z') AS r0, "
                        "INSTR('ababa','ba') AS i, INSTR('abc','') AS i0, INSTR('abc','z') AS iz, "
                        "CEIL(1.2) AS c, FLOOR(1.8) AS f, SQRT(9) AS s, POWER(2,3) AS p, "
                        "REPLACE(NULL,'a','b') AS rn FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'r': 'x-b-x', 'r0': 'abc', 'i': 2, 'i0': 1, 'iz': 0,
             'c': 2, 'f': 1, 's': 3, 'p': 8, 'rn': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL REPLACE/INSTR/math functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT LOWER('AbÇ') AS l, UPPER('aBé') AS u, LOWER(NULL) AS n FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'l': 'abÇ', 'u': 'ABé', 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LOWER/UPPER ASCII functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT TRIM('  ab  ') AS a, TRIM('xxabxy','xy') AS b, "
                        "LTRIM('xxab','x') AS c, RTRIM('ab中中','中') AS d, "
                        "TRIM('ab',NULL) AS e, TRIM('ab','') AS f FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 'ab', 'b': 'ab', 'c': 'ab', 'd': 'ab', 'e': None, 'f': 'ab'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL TRIM optional character set', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT SIGN(-2.5) AS s1, SIGN(0) AS s0, EXP(0) AS e, "
                        "LN(1) AS l, LOG(100) AS g, LOG10(1000) AS g3, LN(0) AS n FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'s1': -1, 's0': 0, 'e': 1, 'l': 0, 'g': 2, 'g3': 3, 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL SIGN/EXP/LN/LOG functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT MOD(7,3) AS a, MOD(-7,3) AS b, MOD(5,0) AS c, "
                        "MOD(NULL,3) AS d FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 1, 'b': -1, 'c': None, 'd': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL MOD function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT ROUND(123.4,-1) AS a, ROUND(-123.4,-1) AS b, "
                        "ROUND(1.5) AS c, ROUND(-1.5) AS d FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 120, 'b': -120, 'c': 2, 'd': -2}]
        js_checks += 1
    except Exception as exc:
        print('FAIL ROUND negative digits', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT TYPEOF(1) AS a, TYPEOF(1.5) AS b, TYPEOF('x') AS c, "
                        "TYPEOF(NULL) AS d, TYPEOF(id) AS e FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 'integer', 'b': 'real', 'c': 'text', 'd': 'null', 'e': 'integer'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL TYPEOF function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT UNICODE('中x') AS u, UNICODE('') AS e, CHAR(20013) AS c, "
                        "CHAR(65) AS a, CHAR(1114112) AS bad FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'u': 20013, 'e': None, 'c': '中', 'a': 'A', 'bad': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL UNICODE/CHAR functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT LENGTH('中a') AS l, CHAR_LENGTH('中a') AS c, "
                        "CHARACTER_LENGTH('中a') AS cc, OCTET_LENGTH('中a') AS o, "
                        "OCTET_LENGTH(NULL) AS n FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'l': 2, 'c': 2, 'cc': 2, 'o': 4, 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL CHAR_LENGTH/OCTET_LENGTH', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT QUOTE(NULL) AS n, QUOTE(42) AS i, "
                        "QUOTE('a''b') AS t, QUOTE('abc') AS s FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'n': 'NULL', 'i': '42', 't': "'a''b'", 's': "'abc'"}]
        js_checks += 1
    except Exception as exc:
        print('FAIL QUOTE function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT HEX('A中') AS h, HEX(NULL) AS n, HEX(42) AS i FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'h': '41E4B8AD', 'n': None, 'i': '3432'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL HEX function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT GREATEST(1,5,3) AS g, LEAST(1,5,3) AS l, "
                        "GREATEST(1,NULL) AS n, LEAST('b','a') AS s FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'g': 5, 'l': 1, 'n': None, 's': 'a'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL GREATEST/LEAST functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT REPEAT('ab',3) AS a, REPEAT('x',0) AS z, "
                        "REPEAT('x',-1) AS neg, REPEAT(NULL,2) AS n FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 'ababab', 'z': '', 'neg': '', 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL REPEAT function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT TYPEOF(CAST('abc' AS BLOB)) AS t, HEX(CAST('A中' AS BLOB)) AS h, "
                        "TYPEOF(CAST(123 AS BLOB)) AS n FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'t': 'blob', 'h': '41E4B8AD', 'n': 'blob'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL CAST AS BLOB', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT CAST('abc' AS BLOB) AS b FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'b': {'base64': 'YWJj'}}]
        js_checks += 1
    except Exception as exc:
        print('FAIL BLOB JSON base64 output', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT SPACE(3) AS sp, SPACE(0) AS z, REVERSE('中a') AS r, "
                        "REVERSE(NULL) AS n FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'sp': '   ', 'z': '', 'r': 'a中', 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL SPACE/REVERSE functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT HEX(X'41E4B8AD') AS h, TYPEOF(X'41') AS t, "
                        "LENGTH(X'4142') AS l FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'h': '41E4B8AD', 't': 'blob', 'l': 2}]
        js_checks += 1
    except Exception as exc:
        print('FAIL blob literal X hex', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT QUOTE(X'41') AS q, CAST(X'41' AS TEXT) AS t, "
                        "OCTET_LENGTH(X'4142') AS n FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'q': "X'41'", 't': 'A', 'n': 2}]
        js_checks += 1
    except Exception as exc:
        print('FAIL blob literal companions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT HEX(UNHEX('41E4B8AD')) AS h, TYPEOF(UNHEX('41')) AS t "
                        "FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'h': '41E4B8AD', 't': 'blob'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL UNHEX function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT (1 IS TRUE) AS a, (0 IS TRUE) AS b, (NULL IS TRUE) AS c, "
                        "(NULL IS NOT TRUE) AS d, (NULL IS UNKNOWN) AS e, (1 IS FALSE) AS f "
                        "FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 1, 'b': 0, 'c': 0, 'd': 1, 'e': 1, 'f': 0}]
        js_checks += 1
    except Exception as exc:
        print('FAIL IS TRUE/FALSE/UNKNOWN', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT (NULL IS DISTINCT FROM NULL) AS a, "
                        "(NULL IS NOT DISTINCT FROM NULL) AS b, "
                        "(1 IS DISTINCT FROM NULL) AS c, "
                        "(1 IS NOT DISTINCT FROM 1) AS d, "
                        "(1 IS DISTINCT FROM 2) AS e FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 0, 'b': 1, 'c': 1, 'd': 1, 'e': 1}]
        js_checks += 1
    except Exception as exc:
        print('FAIL IS DISTINCT FROM', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT CHAR(65,20013,66) AS c, CHAR(65,NULL) AS n FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'c': 'A中B', 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL variadic CHAR function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT CONCAT('a',1,'b') AS c, CONCAT('a',NULL) AS n FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'c': 'a1b', 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL CONCAT function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT CONCAT_WS('-', 'a', NULL, 'b', 1) AS a, "
                        "CONCAT_WS(NULL,'a') AS n, CONCAT_WS('-','a') AS s FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 'a-b-1', 'n': None, 's': 'a'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL CONCAT_WS function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT TRUNC(123.9) AS a, TRUNC(-123.9) AS b, "
                        "TRUNC(123.4,-1) AS c, TRUNC(-123.4,-1) AS d, TRUNC(NULL) AS n "
                        "FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 123, 'b': -123, 'c': 120, 'd': -120, 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL TRUNC/TRUNCATE function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT SIN(0) AS s, COS(0) AS c, TAN(0) AS t, ATAN(0) AS a, "
                        "DEGREES(0) AS d, RADIANS(0) AS r, ASIN(2) AS bad FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'s': 0, 'c': 1, 't': 0, 'a': 0, 'd': 0, 'r': 0, 'bad': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL trigonometric functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT COT(0) AS cot, SEC(0) AS sec, CSC(0) AS csc FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'cot': None, 'sec': 1, 'csc': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL COT/SEC/CSC functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT GROUP_CONCAT(name) AS g, GROUP_CONCAT(DISTINCT name) AS d "
                        "FROM items"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'g': 'alpha,beta,gamma', 'd': 'alpha,beta,gamma'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL GROUP_CONCAT aggregate', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT GROUP_CONCAT(name,'|') AS g, GROUP_CONCAT(name) AS d "
                        "FROM items"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'g': 'alpha|beta|gamma', 'd': 'alpha,beta,gamma'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL GROUP_CONCAT separator', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT TOTAL(1) AS e FROM items WHERE id = 999"], capture_output=True)
    q = subprocess.run([exe, 'sql', json_path, "SELECT TOTAL(1) AS t FROM items"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and q.returncode == 0 and json.loads(p.stdout) == [
            {'e': 0}] and json.loads(q.stdout) == [{'t': 3}]
        js_checks += 1
    except Exception as exc:
        print('FAIL TOTAL aggregate', repr(exc), p.stderr[:160], q.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT ASINH(0) AS s, ACOSH(1) AS c, ATANH(0) AS t, "
                        "ACOSH(0) AS bad, ATANH(1) AS bad2 FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'s': 0, 'c': 0, 't': 0, 'bad': None, 'bad2': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL inverse hyperbolic functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT MIN(3,1,2) AS mn, MAX(3,1,2) AS mx FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'mn': 1, 'mx': 3}]
        js_checks += 1
    except Exception as exc:
        print('FAIL variadic scalar MIN/MAX', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT PI() AS p, E() AS e FROM items LIMIT 1"], capture_output=True)
    try:
        out = json.loads(p.stdout)[0]
        assert p.returncode == 0 and abs(out['p'] - 3.141592653589793) < 1e-12 and \
            abs(out['e'] - 2.718281828459045) < 1e-12
        js_checks += 1
    except Exception as exc:
        print('FAIL PI/E constant functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT LPAD('中a',4,'x') AS a, RPAD('中a',4,'x') AS b, "
                        "LPAD('abcdef',3,'x') AS c, RPAD('ab',4,'xy') AS d, "
                        "LPAD('a',3,'中') AS e, LPAD('中a',1,'x') AS f FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 'xx中a', 'b': '中axx', 'c': 'abc', 'd': 'abxy',
             'e': '中中a', 'f': '中'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LPAD/RPAD functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT LEFT('中abc',2) AS a, RIGHT('中abc',2) AS b, "
                        "LEFT('abc',0) AS c, RIGHT('abc',10) AS d, LEFT(NULL,2) AS n "
                        "FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': '中a', 'b': 'bc', 'c': '', 'd': 'abc', 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LEFT/RIGHT functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT SUBSTR('abcdef',4,-2) AS a, SUBSTR('中abc',3,-1) AS b, "
                        "SUBSTR('abc',1,-1) AS c, SUBSTR('abc',2,2) AS d FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 'bc', 'b': 'a', 'c': '', 'd': 'bc'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL SUBSTR negative length', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT HEX(SUBSTR(CONCAT('a',CHAR(0),'b'),1,3)) AS h, "
                        "OCTET_LENGTH(SUBSTR(CONCAT('a',CHAR(0),'b'),1,3)) AS n "
                        "FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'h': '610062', 'n': 3}]
        js_checks += 1
    except Exception as exc:
        print('FAIL SUBSTR embedded NUL', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT CONCAT('a',CHAR(0),'b') LIKE 'a_b' AS a, "
                        "CONCAT('a',CHAR(0),'b') LIKE 'a%b' AS b FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'a': 1, 'b': 1}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LIKE embedded NUL', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT HEX(ZEROBLOB(3)) AS h, LENGTH(ZEROBLOB(3)) AS l, "
                        "TYPEOF(ZEROBLOB(0)) AS t FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'h': '000000', 'l': 3, 't': 'blob'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL ZEROBLOB function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT LENGTH(RANDOMBLOB(4)) AS l, TYPEOF(RANDOMBLOB(4)) AS t, "
                        "LENGTH(RANDOMBLOB(0)) AS z FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'l': 4, 't': 'blob', 'z': 0}]
        js_checks += 1
    except Exception as exc:
        print('FAIL RANDOMBLOB function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT 'abc' GLOB 'a*' AS a, 'abc' GLOB 'a?c' AS b, "
                        "'abc' GLOB 'a[bd]c' AS c, 'abc' GLOB 'a[^x]c' AS d, "
                        "'abc' GLOB 'A*' AS e, 'abc' NOT GLOB 'x*' AS f "
                        "FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 1, 'b': 1, 'c': 1, 'd': 1, 'e': 0, 'f': 1}]
        js_checks += 1
    except Exception as exc:
        print('FAIL GLOB operator', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT GROUP_CONCAT(DISTINCT CASE WHEN id IN (1,2) THEN 'a' "
                        "ELSE 'b' END, '|') AS g FROM items"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'g': 'a|b'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL GROUP_CONCAT DISTINCT separator combination', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT '中a' GLOB '?a' AS a, 'a中' GLOB 'a?' AS b, "
                        "'中a' GLOB '??' AS c FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 1, 'b': 1, 'c': 1}]
        js_checks += 1
    except Exception as exc:
        print('FAIL GLOB UTF-8 question mark', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT ('a' || 'b') AS a, (NULL || 'b') AS n, (1 || 2) AS num, "
                        "('a' || 'b' = 'ab') AS eq FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 'ab', 'n': None, 'num': '12', 'eq': 1}]
        js_checks += 1
    except Exception as exc:
        print('FAIL || concatenation operator', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT ('2' || '3' + '1') AS prec, "
                        "HEX(SUBSTR(CONCAT('a',CHAR(0),'b') || 'c',1,4)) AS h "
                        "FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'prec': 24, 'h': '61006263'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL || precedence/embedded NUL', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT TYPEOF(RANDOM()) AS t FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'t': 'integer'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL RANDOM function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT ISNULL(NULL) AS a, ISNULL(1) AS b, NOTNULL(NULL) AS c, "
                        "NOTNULL(1) AS d FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 1, 'b': 0, 'c': 0, 'd': 1}]
        js_checks += 1
    except Exception as exc:
        print('FAIL ISNULL/NOTNULL functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT LIKELY(1) AS a, UNLIKELY(0) AS b, "
                        "LIKELIHOOD(5,0.1) AS c FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'a': 1, 'b': 0, 'c': 5}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LIKELY/UNLIKELY/LIKELIHOOD functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT NVL(NULL,'x') AS a, NVL('y','x') AS b, "
                        "NVL(NULL,NULL) AS c FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 'x', 'b': 'y', 'c': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL NVL function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT SQUARE(3) AS a, SQUARE(-4) AS b, SQUARE(NULL) AS n "
                        "FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 9, 'b': 16, 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL SQUARE function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT NVL2(NULL,'a','b') AS a, NVL2(1,'a','b') AS b, "
                        "NVL2(0,'a','b') AS c FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 'b', 'b': 'a', 'c': 'a'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL NVL2 function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT CHARINDEX('bc','abcd') AS a, INSTR('abcd','bc') AS b, "
                        "CHARINDEX('中','a中b') AS c FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'a': 2, 'b': 2, 'c': 2}]
        js_checks += 1
    except Exception as exc:
        print('FAIL CHARINDEX alias', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT SINH(0) AS s, COSH(0) AS c, TANH(0) AS t FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'s': 0, 'c': 1, 't': 0}]
        js_checks += 1
    except Exception as exc:
        print('FAIL hyperbolic functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT LOG2(8) AS l, CBRT(27) AS c, CBRT(-8) AS n, "
                        "LOG2(0) AS z FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'l': 3, 'c': 3, 'n': -2, 'z': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LOG2/CBRT functions', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT 'a_b' LIKE 'a\\_b' ESCAPE '\\' AS t1, "
                        "'axb' LIKE 'a\\_b' ESCAPE '\\' AS f1, "
                        "'100%' LIKE '100\\%' ESCAPE '\\' AS t2, "
                        "'axb' LIKE 'a_b' ESCAPE '\\' AS t3, "
                        "'a%b' LIKE 'a\\%b' ESCAPE '\\' AS t4 FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'t1': 1, 'f1': 0, 't2': 1, 't3': 1, 't4': 1}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LIKE ESCAPE', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT 'abc' LIKE 'abc' ESCAPE 'xx' FROM items LIMIT 1"], capture_output=True)
    if p.returncode == 0 or b'ESCAPE must be a single-character string' not in p.stderr:
        print('FAIL LIKE ESCAPE invalid escape rejection', p.returncode, p.stderr[:160]); failed += 1
    else:
        js_checks += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT 'ab' LIKE 'a中b' ESCAPE '中' AS t1, "
                        "'a中b' LIKE 'a中b' ESCAPE '中' AS f1, "
                        "'a中b' LIKE 'a中b' ESCAPE '\\' AS t2 FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'t1': 1, 'f1': 0, 't2': 1}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LIKE ESCAPE multibyte', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT 'axb' LIKE 'a_b' ESCAPE '' AS t1, "
                        "'a_b' LIKE 'a_b' ESCAPE '' AS t2, "
                        "'a%b' LIKE 'a\\%b' ESCAPE '' AS f1 FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'t1': 1, 't2': 1, 'f1': 0}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LIKE ESCAPE empty disables escape', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT LEN('中abc') AS a, LEN(NULL) AS n FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'a': 4, 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL LEN alias', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT REPLICATE('ab',3) AS a, REPEAT('ab',2) AS b FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'a': 'ababab', 'b': 'abab'}]
        js_checks += 1
    except Exception as exc:
        print('FAIL REPLICATE alias', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT ASCII('A') AS a, ASCII('中') AS u FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'a': 65, 'u': 20013}]
        js_checks += 1
    except Exception as exc:
        print('FAIL ASCII alias', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT ATAN2(0,1) AS a, ATAN2(1,0) AS b, ATAN2(NULL,1) AS n "
                        "FROM items LIMIT 1"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'a': 0, 'b': 1.5707963267948966, 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL ATAN2 function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT HYPOT(3,4) AS a, HYPOT(NULL,4) AS n FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'a': 5, 'n': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL HYPOT function', repr(exc), p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', json_path,
                        "SELECT HYPOT(5,12) AS h, ATAN2(-1,0) AS a FROM items LIMIT 1"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout)[0]['h'] == 13 and \
            abs(json.loads(p.stdout)[0]['a'] + 1.5707963267948966) < 1e-12
        js_checks += 1
    except Exception as exc:
        print('FAIL HYPOT/ATAN2 extra cases', repr(exc), p.stderr[:160]); failed += 1
    float_path = os.path.join(tmp, 'floats.json')
    with open(float_path, 'w', encoding='utf-8') as f:
        f.write('[{"id":1,"ratio":0.5,"metric":1,"name":"a"},'
                '{"id":2,"ratio":-1.25e2,"metric":2.5,"name":"b"},'
                '{"id":3,"ratio":3,"metric":null,"name":"c"}]\n')
    p = subprocess.run([exe, 'sql', float_path,
                        "SELECT id, ratio, metric FROM floats ORDER BY id"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'id': 1, 'ratio': 0.5, 'metric': 1},
            {'id': 2, 'ratio': -125, 'metric': 2.5},
            {'id': 3, 'ratio': 3, 'metric': None}]
        js_checks += 1
    except Exception as exc:
        print('FAIL JSON real numbers', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', float_path,
                        "SELECT id FROM floats WHERE ratio > 1 ORDER BY id"], capture_output=True)
    p2 = subprocess.run([exe, 'sql', float_path,
                         "SELECT SUM(metric) AS s, AVG(ratio) AS a FROM floats"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [{'id': 3}]
        assert p2.returncode == 0 and json.loads(p2.stdout) == [{'s': 3.5, 'a': -40.5}]
        js_checks += 1
    except Exception as exc:
        print('FAIL JSON real filters/aggregates', repr(exc), p.stdout[:200], p2.stdout[:200],
              p.stderr[:160], p2.stderr[:160]); failed += 1
    bad_float = os.path.join(tmp, 'bad_float.json')
    bad_float2 = os.path.join(tmp, 'bad_float2.json')
    open(bad_float, 'w', encoding='utf-8').write('[{"x":1e400}]\n')
    open(bad_float2, 'w', encoding='utf-8').write('[{"x":01}]\n')
    p = subprocess.run([exe, 'sql', bad_float, "SELECT x FROM bad_float"], capture_output=True)
    p2 = subprocess.run([exe, 'sql', bad_float2, "SELECT x FROM bad_float2"], capture_output=True)
    try:
        assert p.returncode != 0 and b'number is out of range' in p.stderr
        assert p2.returncode != 0 and p2.stdout == b''
        js_checks += 1
    except Exception as exc:
        print('FAIL JSON invalid real rejection', repr(exc), p.stderr[:160],
              p2.stderr[:160]); failed += 1
    # Unified Store provider: attach a Store directory to a file primary and
    # use a Store directory as primary with an attached CSV.  Columns are the
    # union of string/integer props keys; collisions with id/type are renamed.
    store_checks = 0
    store_dir = os.path.join(tmp, 'unified_store')
    os.makedirs(store_dir, exist_ok=True)
    with open(os.path.join(store_dir, 'nodes.jsonl'), 'w', encoding='utf-8') as f:
        f.write('{"id":"n1","type":"a","props":{"s":"x","i":1,"id":"weird","bool":true,"mixed":"1"}}\n')
        f.write('{"id":"n2","type":"b","props":{"s":"y","i":2,"id":"weird2","mixed":2}}\n')
        f.write('{"id":"n3","type":"a","props":{"t":"hello"}}\n')
    with open(os.path.join(store_dir, 'edges.jsonl'), 'w', encoding='utf-8') as f:
        f.write('{"src":"n1","label":"to","dst":"n2","props":{"span":"1-2","weight":2.5}}\n')
        f.write('{"src":"n2","label":"other","dst":"n3"}\n')
    p = subprocess.run([exe, 'sql', store_dir, '--abort-after', '1',
                        'SELECT id FROM nodes ORDER BY id'], capture_output=True)
    try:
        assert p.returncode != 0 and p.stdout.endswith(b']\n') and \
            json.loads(p.stdout) == [{'id': 'n1'}] and \
            b'cancelled by consumer after 1 row(s)' in p.stderr
        store_checks += 1
    except Exception as exc:
        print('FAIL legacy Store abort JSON closure', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', store_dir, '--lines', '--abort-after', '1',
                        'SELECT id FROM nodes ORDER BY id'], capture_output=True)
    pgrp = subprocess.run([exe, 'sql', store_dir, '--lines', '--abort-after', '1',
                           'SELECT type, COUNT(*) FROM nodes GROUP BY type'], capture_output=True)
    try:
        assert p.returncode != 0 and p.stdout == b'{"id":"n1"}\n' and \
            b'cancelled by consumer after 1 row(s)' in p.stderr
        assert pgrp.returncode != 0 and pgrp.stdout == b'{"type":"a","count":2}\n' and \
            b'cancelled by consumer after 1 row(s)' in pgrp.stderr
        store_checks += 1
    except Exception as exc:
        print('FAIL legacy Store abort lines/groups', repr(exc), p.stdout[:300],
              pgrp.stdout[:300], pgrp.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', store_dir, '--abort-after', '0',
                        'SELECT id FROM nodes ORDER BY id'], capture_output=True)
    pl = subprocess.run([exe, 'sql', store_dir, '--lines', '--abort-after', '0',
                         'SELECT id FROM nodes ORDER BY id'], capture_output=True)
    pe = subprocess.run([exe, 'sql', store_dir, '--abort-after', '0',
                         'EXPLAIN SELECT id FROM nodes'], capture_output=True)
    try:
        assert p.returncode != 0 and p.stdout == b'[]\n' and \
            b'cancelled by consumer after 0 row(s)' in p.stderr
        assert pl.returncode != 0 and pl.stdout == b'' and \
            b'cancelled by consumer after 0 row(s)' in pl.stderr
        assert pe.returncode != 0 and pe.stdout == b'' and \
            b'cancelled by consumer after 0 row(s)' in pe.stderr
        store_checks += 1
    except Exception as exc:
        print('FAIL legacy Store abort zero boundaries', repr(exc), p.stdout[:160],
              pl.stdout[:160], pe.stdout[:160]); failed += 1
    p = subprocess.run([exe, 'sql', store_dir, '--abort-after', '5',
                        'SELECT id FROM nodes ORDER BY id'], capture_output=True)
    pfull = subprocess.run([exe, 'sql', store_dir,
                            'SELECT id FROM nodes ORDER BY id'], capture_output=True)
    pe = subprocess.run([exe, 'sql', store_dir, '--lines',
                         'EXPLAIN SELECT id FROM nodes WHERE type = \'a\''], capture_output=True)
    try:
        assert p.returncode == 0 and pfull.returncode == 0 and p.stdout == pfull.stdout
        plan = json.loads(pe.stdout)
        assert pe.returncode == 0 and plan.get('table') == 'nodes' and \
            plan.get('access') == 'type_index'
        store_checks += 1
    except Exception as exc:
        print('FAIL legacy Store abort above-total/EXPLAIN', repr(exc), p.stdout[:300],
              pe.stdout[:300], pe.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT * FROM st.nodes ORDER BY id"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'id': 'n1', 'type': 'a', 'i': 1, 'prop_id': 'weird', 'mixed': '1', 's': 'x', 't': None},
            {'id': 'n2', 'type': 'b', 'i': 2, 'prop_id': 'weird2', 'mixed': '2', 's': 'y', 't': None},
            {'id': 'n3', 'type': 'a', 'i': None, 'prop_id': None, 'mixed': None, 's': None, 't': 'hello'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store nodes schema', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT n.type, COUNT(*) AS n FROM st.nodes n "
                        "JOIN st.edges e ON n.id = e.src GROUP BY n.type ORDER BY n.type"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'type': 'a', 'n': 1}, {'type': 'b', 'n': 1}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store nodes JOIN edges', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    store_notes = os.path.join(tmp, 'store_notes.csv')
    with open(store_notes, 'w', encoding='utf-8', newline='') as f:
        f.write('node_id,note\nn1,alpha\nn3,gamma\n')
    p = subprocess.run([exe, 'sql', store_dir, '--attach', 'c=' + store_notes,
                        "SELECT n.id, c.note FROM main.nodes n "
                        "JOIN c.store_notes c ON n.id = c.node_id ORDER BY n.id"],
                       capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'id': 'n1', 'note': 'alpha'}, {'id': 'n3', 'note': 'gamma'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store primary + CSV', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir, '--evidence',
                        "SELECT id, type, s FROM st.nodes WHERE id = 'n1'"], capture_output=True)
    try:
        env = json.loads(p.stdout)
        ev = env[0]['evidence']
        src = ev['source']
        assert p.returncode == 0 and env[0]['row'] == {'id': 'n1', 'type': 'a', 's': 'x'}
        assert src['format'] == 'holo.store.nodes.v1' and src['package_id'].startswith('holo:store:')
        assert len(src['snapshot']) == 64 and src['file_path'] == store_dir
        assert ev['table'] == 'nodes' and ev['object_id'].endswith('/nodes/n1')
        assert ev['row_hash_basis'] == 'canonical_row_values_v1'
        assert ev['primary_key'] == {'column': 'id', 'value': 'n1'}
        assert 'source_content_digest_not_asserted' in ev['limits']
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store node evidence', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', store_dir, '--attach', 'z=' + store_notes,
                        '--evidence',
                        "SELECT n.id, e.label, e.dst FROM main.nodes n JOIN main.edges e "
                        "ON n.id = e.src ORDER BY n.id"], capture_output=True)
    try:
        env = json.loads(p.stdout)
        assert p.returncode == 0 and len(env) == 2
        s0 = env[0]['evidence']['sides']
        assert env[0]['evidence']['query_shape'] == 'inner_join'
        assert s0[0]['evidence']['source']['format'] == 'holo.store.nodes.v1' and \
            s0[0]['evidence']['object_id'].endswith('/nodes/n1')
        assert s0[1]['evidence']['source']['format'] == 'holo.store.edges.v1' and \
            s0[1]['evidence']['object_id'].endswith('/edges/0')
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store join evidence', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir, '--evidence',
                        "SELECT * FROM st.edges WHERE src = 'n1'"], capture_output=True)
    try:
        env = json.loads(p.stdout)
        ev = env[0]['evidence']
        edges_sha = hashlib.sha256(open(os.path.join(store_dir, 'edges.jsonl'), 'rb').read()).hexdigest()
        nodes_sha = hashlib.sha256(open(os.path.join(store_dir, 'nodes.jsonl'), 'rb').read()).hexdigest()
        assert p.returncode == 0 and ev['source']['format'] == 'holo.store.edges.v1'
        assert ev['source']['snapshot'] == edges_sha
        assert ev['source']['package_id'] == 'holo:store:' + nodes_sha
        assert ev['object_id'] == 'holo:store:' + edges_sha + '/edges/0'
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store edges snapshot digest', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    pidx = subprocess.run([exe, 'store-index', store_dir], capture_output=True)
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "EXPLAIN SELECT id FROM st.nodes WHERE i = 1"], capture_output=True)
    a = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT id FROM st.nodes WHERE i = 1"], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT id FROM st.nodes WHERE i + 0 = 1"], capture_output=True)
    p2 = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                         "EXPLAIN SELECT id FROM st.nodes WHERE type = 'a'"], capture_output=True)
    try:
        plan = json.loads(p.stdout)
        assert pidx.returncode == 0 and p.returncode == 0 and a.returncode == 0 and b.returncode == 0
        assert plan['access'] == 'store_index' and 'Store index lookup on nodes.i' in plan['plan']
        assert json.loads(a.stdout) == [{'id': 'n1'}] and a.stdout == b.stdout
        # Multiple matching rows must fall back to a scan (the single-candidate
        # index hook is only usable when the total match count fits).
        assert json.loads(p2.stdout)['access'] == 'full_scan'
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store property index', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "EXPLAIN SELECT id FROM st.nodes WHERE type = 'b'"], capture_output=True)
    a = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT id FROM st.nodes WHERE type = 'b'"], capture_output=True)
    try:
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on nodes.type' in plan['plan']
        assert a.returncode == 0 and json.loads(a.stdout) == [{'id': 'n2'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store node type index', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    type_idx_path = os.path.join(store_dir, 'index', 'node_types.jsonl')
    try:
        original = open(type_idx_path, encoding='utf-8').read()
        lines = original.splitlines()
        if len(lines) > 2:
            open(type_idx_path, 'w', encoding='utf-8').write(
                lines[0] + '\n' + '\n'.join(reversed(lines[1:])) + '\n')
            p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                                "SELECT id FROM st.nodes WHERE type = 'b'"],
                               capture_output=True)
            assert p.returncode == 0 and json.loads(p.stdout) == [{'id': 'n2'}]
            store_checks += 1
        open(type_idx_path, 'w', encoding='utf-8').write(original)
    except Exception as exc:
        print('FAIL node_types unsorted loader', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    props_idx_path = os.path.join(store_dir, 'index', 'props.jsonl')
    try:
        original = open(props_idx_path, encoding='utf-8').read()
        lines = original.splitlines()
        if len(lines) > 2:
            open(props_idx_path, 'w', encoding='utf-8').write(
                lines[0] + '\n' + '\n'.join(reversed(lines[1:])) + '\n')
            p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                                "SELECT id FROM st.nodes WHERE i = 1"],
                               capture_output=True)
            assert p.returncode == 0 and json.loads(p.stdout) == [{'id': 'n1'}]
            store_checks += 1
        open(props_idx_path, 'w', encoding='utf-8').write(original)
    except Exception as exc:
        print('FAIL props unsorted loader', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    edge_idx_path = os.path.join(store_dir, 'index', 'edge_props.jsonl')
    try:
        original = open(edge_idx_path, encoding='utf-8').read()
        lines = original.splitlines()
        if len(lines) > 2:
            open(edge_idx_path, 'w', encoding='utf-8').write(
                lines[0] + '\n' + '\n'.join(reversed(lines[1:])) + '\n')
            p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                                "SELECT src FROM st.edges WHERE span = '1-2'"],
                               capture_output=True)
            assert p.returncode == 0 and json.loads(p.stdout) == [{'src': 'n1'}]
            store_checks += 1
        open(edge_idx_path, 'w', encoding='utf-8').write(original)
    except Exception as exc:
        print('FAIL edge_props unsorted loader', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    legacy_text_dir = os.path.join(tmp, 'legacy_text_sort_store')
    try:
        os.makedirs(os.path.join(legacy_text_dir, 'index'), exist_ok=True)
        nodes_text = '{"id":"n1","type":"doc","props":{"text":"alpha beta"}}\n'
        open(os.path.join(legacy_text_dir, 'nodes.jsonl'), 'w', encoding='utf-8').write(nodes_text)
        digest = hashlib.sha256(nodes_text.encode('utf-8')).hexdigest()
        legacy_text = (
            '{"version":1,"nodes":1,"nodes_sha256":"%s"}\n'
            '{"t":"beta","id":"n1","off":6}\n'
            '{"t":"alpha","id":"n1","off":0}\n' % digest
        )
        open(os.path.join(legacy_text_dir, 'index', 'text.jsonl'), 'w',
             encoding='utf-8').write(legacy_text)
        p = subprocess.run([exe, 'sql', legacy_text_dir,
                            "SELECT id FROM nodes WHERE MATCH('alpha')"],
                           capture_output=True)
        assert p.returncode == 0 and json.loads(p.stdout) == [{'id': 'n1'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL legacy text unsorted loader', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', store_dir,
                        "EXPLAIN SELECT id FROM nodes WHERE type = 'b'"], capture_output=True)
    try:
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan.get('access') == 'type_index'
        store_checks += 1
    except Exception as exc:
        print('FAIL legacy Store type_index plan', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "EXPLAIN SELECT src FROM st.edges WHERE src = 'n1'"], capture_output=True)
    a = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT src, dst FROM st.edges WHERE src = 'n1'"], capture_output=True)
    b = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT src, dst FROM st.edges WHERE src || '' = 'n1'"], capture_output=True)
    try:
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on edges.src' in plan['plan']
        assert json.loads(a.stdout) == [{'src': 'n1', 'dst': 'n2'}] and a.stdout == b.stdout
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store edge index', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "EXPLAIN SELECT src, dst FROM st.edges WHERE label = 'other'"], capture_output=True)
    a = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT src, dst FROM st.edges WHERE label = 'other'"], capture_output=True)
    try:
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on edges.label' in plan['plan']
        assert a.returncode == 0 and json.loads(a.stdout) == [{'src': 'n2', 'dst': 'n3'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store edge label index', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "EXPLAIN SELECT src, dst FROM st.edges WHERE span = '1-2'"], capture_output=True)
    a = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT src, dst FROM st.edges WHERE span = '1-2'"], capture_output=True)
    try:
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on edges.span' in plan['plan']
        assert a.returncode == 0 and json.loads(a.stdout) == [{'src': 'n1', 'dst': 'n2'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store edge property index', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "EXPLAIN SELECT src, dst FROM st.edges WHERE weight = 2.5"], capture_output=True)
    a = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT src, dst FROM st.edges WHERE weight = 2.5"], capture_output=True)
    try:
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on edges.weight' in plan['plan']
        assert a.returncode == 0 and json.loads(a.stdout) == [{'src': 'n1', 'dst': 'n2'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store edge REAL property index', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    snap_root = os.path.join(tmp, 'unified_store_snapshot')
    imp = subprocess.run([exe, 'snapshot', 'import', store_dir, snap_root],
                         capture_output=True)
    reb = subprocess.run([exe, 'snapshot', 'rebuild-index', snap_root],
                         capture_output=True)
    try:
        gens = sorted(d for d in os.listdir(os.path.join(snap_root, '.holosnap'))
                      if d.startswith('gen-'))
        gen_data = os.path.join(snap_root, '.holosnap', gens[-1], 'data')
        snap_index = os.path.join(gen_data, 'index', 'edge_props.jsonl')
        snap_type_index = os.path.join(gen_data, 'index', 'node_types.jsonl')
        p = subprocess.run([exe, 'sql', gen_data, '--store-unified',
                            "EXPLAIN SELECT src, dst FROM edges WHERE weight = 2.5"],
                           capture_output=True)
        plan = json.loads(p.stdout)
        p2 = subprocess.run([exe, 'sql', gen_data, '--store-unified',
                             "EXPLAIN SELECT id FROM nodes WHERE type='b'"],
                            capture_output=True)
        plan2 = json.loads(p2.stdout)
        assert imp.returncode == 0 and reb.returncode == 0 and os.path.isfile(snap_index)
        assert os.path.isfile(snap_type_index)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on edges.weight' in plan['plan']
        assert p2.returncode == 0 and plan2['access'] == 'store_index' and \
            'Store index lookup on nodes.type' in plan2['plan']
        store_checks += 1
        open(snap_type_index, 'w', encoding='utf-8').write('not json')
        p3 = subprocess.run([exe, 'sql', snap_root, '--store-unified',
                             "EXPLAIN SELECT id FROM nodes WHERE type='b'"],
                            capture_output=True)
        plan3 = json.loads(p3.stdout)
        assert p3.returncode == 0 and plan3['access'] == 'full_scan'
        assert open(snap_type_index, encoding='utf-8').read() == 'not json'
        store_checks += 1
    except Exception as exc:
        print('FAIL snapshot edge_props rebuild-index', repr(exc),
              imp.stderr[:160], reb.stderr[:160], p.stdout[:300], p.stderr[:160]); failed += 1
    stat = subprocess.run([exe, 'store-stat', store_dir], capture_output=True)
    try:
        info = json.loads(stat.stdout)
        assert stat.returncode == 0 and info.get('node_types_indexed') is True and \
            info.get('edge_indexed') is True and \
            info.get('edge_props_indexed') is True
        store_checks += 1
    except Exception as exc:
        print('FAIL store-stat edge_props_indexed', repr(exc), stat.stdout[:300], stat.stderr[:160]); failed += 1
    stale_store = os.path.join(tmp, 'edge_props_stale_store')
    os.makedirs(stale_store, exist_ok=True)
    open(os.path.join(stale_store, 'nodes.jsonl'), 'w', encoding='utf-8').write(
        '{"id":"n1","type":"doc","props":{}}\n')
    open(os.path.join(stale_store, 'edges.jsonl'), 'w', encoding='utf-8').write(
        '{"src":"n1","label":"to","dst":"n1","props":{"span":"old","num":1}}\n')
    try:
        assert subprocess.run([exe, 'store-index', stale_store], capture_output=True).returncode == 0
        open(os.path.join(stale_store, 'edges.jsonl'), 'w', encoding='utf-8').write(
            '{"src":"n1","label":"to","dst":"n1","props":{"span":"new","num":1}}\n')
        p = subprocess.run([exe, 'sql', stale_store, '--store-unified',
                            "EXPLAIN SELECT src FROM edges WHERE span='new'"], capture_output=True)
        a = subprocess.run([exe, 'sql', stale_store, '--store-unified',
                            "SELECT src FROM edges WHERE span='new'"], capture_output=True)
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on edges.span' in plan['plan']
        assert a.returncode == 0 and json.loads(a.stdout) == [{'src': 'n1'}]
        store_checks += 1
        assert subprocess.run([exe, 'store-index', stale_store], capture_output=True).returncode == 0
        open(os.path.join(stale_store, 'index', 'edge_props.jsonl'), 'w', encoding='utf-8').write('not json')
        p = subprocess.run([exe, 'sql', stale_store, '--store-unified',
                            "EXPLAIN SELECT src FROM edges WHERE span='new'"], capture_output=True)
        a = subprocess.run([exe, 'sql', stale_store, '--store-unified',
                            "SELECT src FROM edges WHERE span='new'"], capture_output=True)
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on edges.span' in plan['plan']
        assert a.returncode == 0 and json.loads(a.stdout) == [{'src': 'n1'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL edge_props stale/corrupt auto-rebuild', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    try:
        open(os.path.join(stale_store, 'nodes.jsonl'), 'w', encoding='utf-8').write(
            '{"id":"n1","type":"xyz","props":{}}\n')
        p = subprocess.run([exe, 'sql', stale_store, '--store-unified',
                            "EXPLAIN SELECT id FROM nodes WHERE type='xyz'"], capture_output=True)
        a = subprocess.run([exe, 'sql', stale_store, '--store-unified',
                            "SELECT id FROM nodes WHERE type='xyz'"], capture_output=True)
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on nodes.type' in plan['plan']
        assert a.returncode == 0 and json.loads(a.stdout) == [{'id': 'n1'}]
        store_checks += 1
        stat2 = subprocess.run([exe, 'store-stat', stale_store], capture_output=True)
        assert stat2.returncode == 0 and json.loads(stat2.stdout).get('node_types_indexed') is True
        store_checks += 1
        open(os.path.join(stale_store, 'index', 'node_types.jsonl'), 'w',
             encoding='utf-8').write('not json')
        p = subprocess.run([exe, 'sql', stale_store, '--store-unified',
                            "EXPLAIN SELECT id FROM nodes WHERE type='xyz'"], capture_output=True)
        a = subprocess.run([exe, 'sql', stale_store, '--store-unified',
                            "SELECT id FROM nodes WHERE type='xyz'"], capture_output=True)
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'store_index' and \
            'Store index lookup on nodes.type' in plan['plan']
        assert a.returncode == 0 and json.loads(a.stdout) == [{'id': 'n1'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL node_types stale/corrupt auto-rebuild', repr(exc),
              p.stdout[:300], p.stderr[:160]); failed += 1
    lazy_store = os.path.join(tmp, 'lazy_type_store')
    try:
        os.makedirs(lazy_store, exist_ok=True)
        open(os.path.join(lazy_store, 'nodes.jsonl'), 'w', encoding='utf-8').write(
            '{"id":"n1","type":"doc","props":{}}\n')
        open(os.path.join(lazy_store, 'edges.jsonl'), 'w', encoding='utf-8').write('')
        assert subprocess.run([exe, 'store-index', lazy_store], capture_output=True).returncode == 0
        type_index = os.path.join(lazy_store, 'index', 'node_types.jsonl')
        os.remove(type_index)
        lazy_env = dict(os.environ)
        lazy_env['HOLO_STORE_LAZY_BYTES'] = '1'
        p = subprocess.run([exe, 'sql', lazy_store, '--store-unified',
                            "EXPLAIN SELECT id FROM nodes WHERE type='doc'"],
                           capture_output=True, env=lazy_env)
        plan = json.loads(p.stdout)
        assert p.returncode == 0 and plan['access'] == 'full_scan'
        assert not os.path.exists(type_index)
        store_checks += 1
        lazy_stat = subprocess.run([exe, 'store-stat', lazy_store], capture_output=True, env=lazy_env)
        assert lazy_stat.returncode == 0 and json.loads(lazy_stat.stdout).get('node_types_indexed') is False
        store_checks += 1
        legacy_lazy = subprocess.run([exe, 'sql', lazy_store,
                                      "EXPLAIN SELECT id FROM nodes WHERE type='doc'"],
                                     capture_output=True, env=lazy_env)
        legacy_plan = json.loads(legacy_lazy.stdout)
        assert legacy_lazy.returncode == 0 and legacy_plan.get('access') == 'full_scan'
        store_checks += 1
    except Exception as exc:
        print('FAIL lazy Store type_index no auto-write', repr(exc),
              p.stdout[:300], p.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + store_dir,
                        "SELECT src, span FROM st.edges ORDER BY src"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'src': 'n1', 'span': '1-2'}, {'src': 'n2', 'span': None}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store edge properties', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    text_store = os.path.join(tmp, 'store_text')
    text_scan = os.path.join(tmp, 'store_text_scan')
    os.makedirs(text_store, exist_ok=True)
    os.makedirs(text_scan, exist_ok=True)
    text_nodes = (
        '{"id":"n1","type":"doc","props":{"text":"alpha beta","kind":"a"}}\n'
        '{"id":"n2","type":"doc","props":{"text":"beta gamma","kind":"b"}}\n'
        '{"id":"n3","type":"doc","props":{"text":"alpha gamma delta","kind":"c"}}\n')
    text_edges = '{"src":"n1","label":"to","dst":"n2"}\n'
    for d in (text_store, text_scan):
        open(os.path.join(d, 'nodes.jsonl'), 'w', encoding='utf-8').write(text_nodes)
        open(os.path.join(d, 'edges.jsonl'), 'w', encoding='utf-8').write(text_edges)
    tidx = subprocess.run([exe, 'store-text-index', text_store], capture_output=True)
    p = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + text_store,
                        "EXPLAIN SELECT id FROM st.nodes WHERE MATCH(text, 'alpha')"], capture_output=True)
    try:
        plan = json.loads(p.stdout)
        assert tidx.returncode == 0 and p.returncode == 0
        assert plan['access'] == 'store_text' and 'Store text index MATCH' in plan['plan']
        assert 'nodes.text' in plan['plan']
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store text index EXPLAIN', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    text_queries = [
        ("SELECT id FROM st.nodes WHERE MATCH(text, 'alpha') ORDER BY id", [{'id': 'n1'}, {'id': 'n3'}]),
        ("SELECT id FROM st.nodes WHERE MATCH(text, 'beta gamma') ORDER BY id", [{'id': 'n2'}]),
        ("SELECT id FROM st.nodes WHERE PHRASE(text, 'alpha beta') ORDER BY id", [{'id': 'n1'}]),
        ("SELECT id FROM st.nodes WHERE NEAR(text, 'alpha beta', 3) ORDER BY id", [{'id': 'n1'}]),
    ]
    try:
        for sql, expected in text_queries:
            a = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + text_store, sql], capture_output=True)
            b = subprocess.run([exe, 'sql', bundle, '--attach', 'st=' + text_scan, sql], capture_output=True)
            assert a.returncode == 0 and b.returncode == 0
            assert json.loads(a.stdout) == expected and a.stdout == b.stdout
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store text index MATCH/PHRASE/NEAR', repr(exc), p.stdout[:300], p.stderr[:160]); failed += 1
    real_store = os.path.join(tmp, 'store_real')
    os.makedirs(real_store, exist_ok=True)
    open(os.path.join(real_store, 'nodes.jsonl'), 'w', encoding='utf-8').write(
        '{"id":"n1","type":"a","props":{"score":1.5,"mixed_real":"x","intreal":2}}\n'
        '{"id":"n2","type":"b","props":{"score":2,"mixed_real":3.5,"intreal":2.25}}\n'
        '{"id":"n3","type":"a","props":{"score":-0.25,"mixed_real":4}}\n')
    open(os.path.join(real_store, 'edges.jsonl'), 'w', encoding='utf-8').write(
        '{"src":"n1","label":"to","dst":"n2","props":{"weight":0.5,"span":"1-3"}}\n')
    try:
        q1 = subprocess.run([exe, 'sql', bundle, '--attach', 'sr=' + real_store,
                             "SELECT id, score, intreal, mixed_real FROM sr.nodes ORDER BY id"],
                            capture_output=True)
        q2 = subprocess.run([exe, 'sql', bundle, '--attach', 'sr=' + real_store,
                             "SELECT SUM(score) AS s, AVG(score) AS a, SUM(intreal) AS ir FROM sr.nodes"],
                            capture_output=True)
        q3 = subprocess.run([exe, 'sql', bundle, '--attach', 'sr=' + real_store,
                             "SELECT id FROM sr.nodes WHERE score > 1.6 ORDER BY id"],
                            capture_output=True)
        assert q1.returncode == 0 and json.loads(q1.stdout) == [
            {'id': 'n1', 'score': 1.5, 'intreal': 2, 'mixed_real': 'x'},
            {'id': 'n2', 'score': 2, 'intreal': 2.25, 'mixed_real': '3.5'},
            {'id': 'n3', 'score': -0.25, 'intreal': None, 'mixed_real': '4'}]
        assert q2.returncode == 0 and json.loads(q2.stdout) == [
            {'s': 3.25, 'a': 1.0833333333333333, 'ir': 4.25}]
        assert q3.returncode == 0 and json.loads(q3.stdout) == [{'id': 'n2'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store REAL properties', repr(exc), q1.stdout[:300],
              q2.stdout[:200], q1.stderr[:160]); failed += 1
    eq = subprocess.run([exe, 'sql', bundle, '--attach', 'sr=' + real_store,
                         "SELECT src, weight, span FROM sr.edges"], capture_output=True)
    try:
        assert eq.returncode == 0 and json.loads(eq.stdout) == [
            {'src': 'n1', 'weight': 0.5, 'span': '1-3'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store REAL edge properties', repr(exc),
              eq.stdout[:300], eq.stderr[:160]); failed += 1
    ridx = subprocess.run([exe, 'store-index', real_store], capture_output=True)
    ep = subprocess.run([exe, 'sql', bundle, '--attach', 'sr=' + real_store,
                         "EXPLAIN SELECT id FROM sr.nodes WHERE score = 2"], capture_output=True)
    rq = subprocess.run([exe, 'sql', bundle, '--attach', 'sr=' + real_store,
                         "SELECT id FROM sr.nodes WHERE score = 2"], capture_output=True)
    rq2 = subprocess.run([exe, 'sql', bundle, '--attach', 'sr=' + real_store,
                          "SELECT id FROM sr.nodes WHERE intreal = 2.25"], capture_output=True)
    try:
        assert ridx.returncode == 0 and json.loads(ep.stdout)['access'] == 'store_index'
        assert rq.returncode == 0 and json.loads(rq.stdout) == [{'id': 'n2'}]
        assert rq2.returncode == 0 and json.loads(rq2.stdout) == [{'id': 'n2'}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store REAL property index', repr(exc),
              ep.stdout[:300], rq.stdout[:200], ep.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', store_dir, '--store-unified',
                        "SELECT type, COUNT(*) AS n FROM nodes GROUP BY type ORDER BY type"],
                       capture_output=True)
    p2 = subprocess.run([exe, 'sql', store_dir, '--store-unified',
                         "SELECT src, span FROM edges ORDER BY src"], capture_output=True)
    pbad = subprocess.run([exe, 'sql', store_dir, '--store-unified', '--units', 'docs',
                           "SELECT COUNT(*) AS n FROM nodes"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'type': 'a', 'n': 2}, {'type': 'b', 'n': 1}]
        assert p2.returncode == 0 and json.loads(p2.stdout) == [
            {'src': 'n1', 'span': '1-2'}, {'src': 'n2', 'span': None}]
        assert pbad.returncode != 0 and b'--store-unified' in pbad.stderr
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store primary mode', repr(exc), p.stdout[:250],
              p2.stdout[:250], pbad.stderr[:160]); failed += 1
    p = subprocess.run([exe, 'sql', store_dir, '--store-unified', '--attach', 'o=' + real_store,
                        "SELECT m.id, o.score FROM main.nodes m JOIN o.nodes o ON m.id = o.id "
                        "ORDER BY m.id"], capture_output=True)
    try:
        assert p.returncode == 0 and json.loads(p.stdout) == [
            {'id': 'n1', 'score': 1.5}, {'id': 'n2', 'score': 2},
            {'id': 'n3', 'score': -0.25}]
        store_checks += 1
    except Exception as exc:
        print('FAIL unified Store primary with attachment', repr(exc),
              p.stdout[:300], p.stderr[:160]); failed += 1
    pipe_checks = 0
    def broken_pipe_sql(extra_args):
        proc = subprocess.Popen([exe, 'sql', bundle] + extra_args,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            first = proc.stdout.read(16)
            proc.stdout.close()
            try:
                rc = proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = None
            err = proc.stderr.read()
            return first, rc, err
        finally:
            if proc.poll() is None:
                proc.kill(); proc.wait()
            proc.stderr.close()
    first = first_l = b''
    rc = rc_l = None
    err = err_l = b''
    try:
        first, rc, err = broken_pipe_sql(["SELECT body FROM longtext WHERE id = 1"])
        first_l, rc_l, err_l = broken_pipe_sql(
            ["--lines", "SELECT body FROM longtext ORDER BY id"])
        assert len(first) > 0 and len(first_l) > 0
        assert rc is not None and rc != 0 and b'output write failed' in err
        assert rc_l is not None and rc_l != 0 and b'output write failed' in err_l
        pipe_checks += 1
    except Exception as exc:
        print('FAIL SQL output write failure exit', repr(exc), first[:60], rc,
              err[:160], first_l[:60], rc_l, err_l[:160]); failed += 1
    io_checks = 0
    try:
        io_env = dict(os.environ, HOLO_SQL_IO_STATS='1')
        p_plain = subprocess.run(
            [exe, 'sql', bundle, "SELECT name, note FROM items ORDER BY id"],
            capture_output=True)
        p_io = subprocess.run(
            [exe, 'sql', bundle, "SELECT name, note FROM items ORDER BY id"],
            capture_output=True, env=io_env)
        p_count = subprocess.run(
            [exe, 'sql', bundle, "SELECT COUNT(*) AS n FROM items"],
            capture_output=True, env=io_env)
        io_lines = [json.loads(line) for line in p_io.stderr.splitlines()
                    if line.startswith(b'{"io_stats":')]
        count_lines = [json.loads(line) for line in p_count.stderr.splitlines()
                       if line.startswith(b'{"io_stats":')]
        st = io_lines[0]['io_stats'] if len(io_lines) == 1 else {}
        ct = count_lines[0]['io_stats'] if len(count_lines) == 1 else {}
        assert p_io.returncode == 0 and p_count.returncode == 0
        assert p_io.stdout == p_plain.stdout
        assert st.get('blocks_loaded', 0) > 0 and st.get('cache_hits', 0) >= 0
        assert st['block_header_bytes'] == 24 * st['blocks_loaded']
        assert st['raw_block_bytes'] > 0 and st['stored_payload_bytes'] > 0
        assert st['raw_blocks'] + st['compressed_blocks'] == st['blocks_loaded']
        assert ct.get('blocks_loaded') == 0 and ct.get('raw_block_bytes') == 0
        io_checks += 1
    except Exception as exc:
        print('FAIL bundle IO stats hook', repr(exc), p_io.stderr[:180],
              p_count.stderr[:180]); failed += 1
    print('query_smoke:', 'PASS' if failed == 0 else f'FAIL ({failed})', '-',
          len(checks) + 3 + 7 + ev_checks + sp_checks + js_checks + grp_checks +
          join_spill_checks + store_checks + pipe_checks + io_checks, 'checks')
    if '--keep' not in sys.argv:
        import shutil; shutil.rmtree(tmp, ignore_errors=True)
    return 1 if failed else 0

if __name__ == '__main__':
    sys.exit(main())
