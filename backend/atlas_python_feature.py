"""NETWORK ATLAS Python/SQLite backend for the existing NEXUS session.

Python 3.8+, Flask (already used by PORTSEC), stdlib SQLite only.
Does not alter the legacy localStorage/IndexedDB storage.
"""
from __future__ import annotations

import copy
from contextlib import contextmanager
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import time
import uuid

from flask import Response, abort, jsonify, request

HERE = Path(__file__).resolve().parent
ASSETS = HERE / "nexus_control_assets" / "atlas_python"
if not ASSETS.is_dir():  # local isolated tests; deployed package always uses nexus_control_assets
    ASSETS = HERE / "assets"
TYPES = json.loads((ASSETS / "device_types.json").read_text(encoding="utf-8"))
TYPES_BY_ID = {item["id"]: item for item in TYPES}
assert len(TYPES) == 115 and len(TYPES_BY_ID) == 115
MAX_BYTES = 4 * 1024 * 1024
MAX_BULK_BYTES = 16 * 1024 * 1024
MAX_BULK_DIAGRAMS = 300
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; "
       "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'self'; object-src 'none'")


class InputError(ValueError):
    pass


def _text(value, max_len=160):
    if value is None:
        return ''
    if not isinstance(value, str):
        raise InputError('Текстовое поле имеет неверный тип')
    return value.strip()[:max_len]


def _number(value, low, high, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not low <= value <= high:
        raise InputError('Некорректное число: ' + name)
    return value


def _payload(max_bytes=MAX_BYTES):
    if request.content_length is not None and request.content_length > max_bytes:
        abort(413)
    raw = request.get_data(cache=False)
    if len(raw) > max_bytes:
        abort(413)
    try:
        data = json.loads(raw.decode('utf-8'), parse_constant=lambda s: (_ for _ in ()).throw(ValueError(s)))
    except (UnicodeDecodeError, ValueError):
        raise InputError('Ожидается корректный JSON')
    if not isinstance(data, dict):
        raise InputError('Ожидается объект JSON')
    return data


def validate_graph(source):
    if not isinstance(source, dict):
        raise InputError('Схема должна быть объектом')
    g = copy.deepcopy(source)
    nodes, edges, zones = g.get('nodes'), g.get('edges'), g.get('zones', [])
    if not isinstance(nodes, list) or len(nodes) > 2500 or not isinstance(edges, list) or len(edges) > 10000:
        raise InputError('Недопустимое число устройств или соединений')
    if not isinstance(zones, list) or len(zones) > 3000:
        raise InputError('Некорректные области схемы')
    g['name'] = _text(g.get('name') or 'Новая схема', 160)
    g['schema'] = 'network-atlas-v1'
    g['width'] = _number(g.get('width', 1600), 300, 200000, 'width')
    g['height'] = _number(g.get('height', 1100), 300, 200000, 'height')
    ids = set()
    for n in nodes:
        if not isinstance(n, dict):
            raise InputError('Некорректное устройство')
        ident = n.get('id')
        if not isinstance(ident, str) or not 1 <= len(ident) <= 160 or ident in ids:
            raise InputError('Неверный либо повторяющийся ID устройства')
        ids.add(ident)
        if n.get('type') not in TYPES_BY_ID:
            raise InputError('Неизвестный тип устройства')
        n['label'] = _text(n.get('label', ''), 4000 if n['type'] == 'text' else 800)
        n['x'] = _number(n.get('x'), -200000, 200000, 'x')
        n['y'] = _number(n.get('y'), -200000, 200000, 'y')
        for field, limit in (('ip', 80), ('mac', 40), ('vlan', 120), ('note', 200)):
            n[field] = _text(n.get(field, ''), limit)
    edge_ids = set()
    for e in edges:
        if not isinstance(e, dict):
            raise InputError('Некорректная линия')
        ident = e.get('id')
        if not isinstance(ident, str) or not 1 <= len(ident) <= 160 or ident in edge_ids:
            raise InputError('Повторяющийся ID соединения')
        edge_ids.add(ident)
        if e.get('from') not in ids or e.get('to') not in ids:
            raise InputError('Соединение с отсутствующим устройством')
        e['label'] = _text(e.get('label', ''), 240)
        e['kind'] = _text(e.get('kind', 'copper'), 32)
        if e['kind'] not in ('trunk','fiber','copper','backup','logical','down'):
            raise InputError('Неизвестный тип соединения')
    for z in zones:
        if not isinstance(z, list) or len(z) < 5:
            raise InputError('Некорректная область')
        z[0] = _text(z[0], 800)
        for i in range(1, 5):
            z[i] = _number(z[i], -200000, 200000, 'zone')
    g['nodes'], g['edges'], g['zones'] = nodes, edges, zones
    try:
        encoded = json.dumps(g, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
    except (ValueError, TypeError, OverflowError):
        raise InputError('Некорректный формат схемы')
    if len(encoded.encode('utf-8')) > MAX_BYTES:
        raise InputError('Схема больше 4 МБ')
    return g, encoded


def _safe_identifier(id_):
    if not isinstance(id_, str) or not re.fullmatch(r'[0-9a-f]{32}', id_):
        abort(404)
    return id_


def _connect(path):
    path = Path(path)
    if not path.parent.is_dir():
        raise RuntimeError('Каталог NEXUS config отсутствует')
    if path.is_symlink():
        raise RuntimeError('Недопустимый файл SQLite (symlink)')
    if not path.exists():
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            fd = os.open(str(path), flags, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
    db = sqlite3.connect(str(path), timeout=3, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.execute('PRAGMA busy_timeout=3000')
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA synchronous=FULL')
        db.executescript('''
        CREATE TABLE IF NOT EXISTS diagrams(
          id TEXT PRIMARY KEY, name TEXT NOT NULL, graph TEXT NOT NULL,
          version INTEGER NOT NULL CHECK(version>0), updated INTEGER NOT NULL,
          actor TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS revisions(
          diagram_id TEXT NOT NULL, version INTEGER NOT NULL, graph TEXT NOT NULL,
          updated INTEGER NOT NULL, actor TEXT NOT NULL,
          PRIMARY KEY(diagram_id,version));
        CREATE TABLE IF NOT EXISTS imports(
          fingerprint TEXT PRIMARY KEY, created INTEGER NOT NULL, imported_count INTEGER NOT NULL);
        ''')
    except BaseException:
        db.close()
        raise
    return db


@contextmanager
def _db(path):
    db = _connect(path)
    try:
        yield db
    finally:
        db.close()

def _brief(row):
    return {'id':row['id'],'name':row['name'],'version':row['version'],'updated':row['updated'],'actor':row['actor']}


def _project_diagrams(project):
    # Import the legacy tree, retaining path names and original graph fields.
    if not isinstance(project, dict):
        raise InputError('Неверный проект')
    if project.get('schema') == 'network-atlas-v1':
        g, encoded = validate_graph(project)
        return [(g['name'], encoded)]
    if project.get('schema') == 'network-atlas-python-backup-v1':
        supplied = project.get('diagrams')
        if not isinstance(supplied, list) or len(supplied)>MAX_BULK_DIAGRAMS:
            raise InputError('Слишком много схем в резервной копии')
        out=[]
        for item in supplied:
            if not isinstance(item, dict):
                raise InputError('Некорректная схема резервной копии')
            g, _ = validate_graph(item.get('graph'))
            g['name'] = _text(item.get('name') or g['name'],160)
            _, encoded = validate_graph(g)
            out.append((g['name'],encoded))
        return out
    root = project.get('root')
    if not isinstance(root, dict) or root.get('type') != 'folder':
        raise InputError('Не найдено дерево проекта NETWORK ATLAS')
    out, seen = [], set()

    def walk(item, path, depth):
        if depth > 32 or len(seen) > 10000:
            raise InputError('Слишком глубокое дерево')
        ident = item.get('id')
        if not isinstance(ident, str) or ident in seen:
            raise InputError('Некорректные ID дерева')
        seen.add(ident)
        name = _text(item.get('name', ''), 120)
        if item.get('type') == 'folder':
            children = item.get('children')
            if not isinstance(children, list):
                raise InputError('Повреждённый раздел')
            for child in children:
                if not isinstance(child, dict):
                    raise InputError('Повреждённый элемент дерева')
                walk(child, path + ([name] if depth else []), depth + 1)
        elif item.get('type') == 'diagram' and isinstance(item.get('graph'), dict):
            g, _ = validate_graph(item['graph'])
            g['name'] = ' / '.join(path+[name])[:160] or g['name']
            _, encoded = validate_graph(g)
            out.append((g['name'], encoded))
            if len(out) > MAX_BULK_DIAGRAMS:
                raise InputError('За один импорт не более 300 схем')
        elif item.get('type') == 'diagram' and isinstance(item.get('legacySvg'), str):
            raise InputError('В дереве есть SVG без редактируемых данных — экспортируйте отдельно')
        else:
            raise InputError('Неподдерживаемый элемент дерева')

    walk(root, [], 0)
    return out


def register_atlas_python(app, signed_in, require_csrf, db_path):
    """Attach routes only under the NEXUS authentication closure."""
    def actor():
        s = signed_in()
        if s is None:
            abort(401)
        return str(s.get('username', 'admin'))[:120]

    def no_cache(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        return response

    def api_response(data, status=200):
        response = jsonify(data)
        response.status_code = status
        return no_cache(response)

    @app.route('/nexus-control/gojo/python', methods=['GET'])
    def atlas_python_page():
        s = signed_in()
        if s is None:
            abort(401)
        page = (ASSETS / 'index.html').read_text(encoding='utf-8')
        page = page.replace('__ATLAS_CSRF__', html.escape(s['csrf'], quote=True))
        response = Response(page, content_type='text/html; charset=utf-8')
        response.headers['Content-Security-Policy'] = CSP
        return no_cache(response)

    @app.route('/nexus-control/gojo/python/assets/<name>', methods=['GET'])
    def atlas_python_asset(name):
        actor()
        allowed = {'editor.js':'application/javascript', 'editor.css':'text/css'}
        if name not in allowed:
            abort(404)
        return no_cache(Response((ASSETS / name).read_bytes(), content_type=allowed[name]+'; charset=utf-8'))

    @app.route('/nexus-control/gojo/python/api/types', methods=['GET'])
    def atlas_python_types():
        actor()
        return api_response({'types': TYPES})

    @app.route('/nexus-control/gojo/python/api/diagrams', methods=['GET'])
    def atlas_python_list():
        actor()
        with _db(db_path) as db:
            rows = db.execute('SELECT id,name,version,updated,actor FROM diagrams ORDER BY updated DESC').fetchall()
        return api_response({'diagrams': [_brief(r) for r in rows]})

    @app.route('/nexus-control/gojo/python/api/diagram/<id_>', methods=['GET'])
    def atlas_python_get(id_):
        actor()
        with _db(db_path) as db:
            row = db.execute('SELECT * FROM diagrams WHERE id=?', (_safe_identifier(id_),)).fetchone()
        if row is None:
            abort(404)
        return api_response({'diagram': _brief(row), 'graph':json.loads(row['graph'])})

    @app.route('/nexus-control/gojo/python/api/diagrams', methods=['POST'])
    def atlas_python_create():
        s = require_csrf()
        data = _payload()
        name = _text(data.get('name', 'Новая схема'), 160) or 'Новая схема'
        g, encoded = validate_graph(data.get('graph') or {'name':name,'width':1600,'height':1100,'nodes':[],'edges':[],'zones':[]})
        g['name'] = name
        _, encoded = validate_graph(g)
        ident, now, user = uuid.uuid4().hex, int(time.time()), str(s.get('username', 'admin'))[:120]
        with _db(db_path) as db:
            db.execute('INSERT INTO diagrams VALUES(?,?,?,?,?,?)', (ident,name,encoded,1,now,user))
        return api_response({'id':ident,'version':1,'name':name}, 201)

    @app.route('/nexus-control/gojo/python/api/diagram/<id_>/save', methods=['POST'])
    def atlas_python_save(id_):
        s = require_csrf()
        data = _payload()
        version = data.get('version')
        if not isinstance(version,int) or isinstance(version,bool) or version < 1:
            raise InputError('Нужна версия схемы')
        g, encoded = validate_graph(data.get('graph'))
        ident = _safe_identifier(id_)
        now, user = int(time.time()), str(s.get('username','admin'))[:120]
        db = _connect(db_path)
        try:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT version,graph FROM diagrams WHERE id=?',(ident,)).fetchone()
            if row is None:
                db.execute('ROLLBACK')
                abort(404)
            if row['version'] != version:
                db.execute('ROLLBACK')
                return api_response({'error':'Схема изменена в другом окне, перезагрузите её', 'current_version':row['version']}, 409)
            db.execute('INSERT INTO revisions VALUES(?,?,?,?,?)', (ident,version,row['graph'],now,user))
            db.execute('UPDATE diagrams SET name=?, graph=?, version=?, updated=?, actor=? WHERE id=?',
                       (g['name'],encoded,version+1,now,user,ident))
            db.execute('DELETE FROM revisions WHERE diagram_id=? AND version<?', (ident,max(0,version-19)))
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        finally:
            db.close()
        return api_response({'id':ident,'version':version+1,'updated':now})

    @app.route('/nexus-control/gojo/python/api/import', methods=['POST'])
    def atlas_python_import():
        s = require_csrf()
        data = _payload(MAX_BULK_BYTES)
        project = data.get('project')
        diagrams = _project_diagrams(project)
        if not diagrams:
            raise InputError('В проекте нет схем')
        encoded = json.dumps(project,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')
        digest = hashlib.sha256(encoded).hexdigest()
        now, user = int(time.time()), str(s.get('username','admin'))[:120]
        db = _connect(db_path)
        try:
            db.execute('BEGIN IMMEDIATE')
            prior = db.execute('SELECT imported_count FROM imports WHERE fingerprint=?',(digest,)).fetchone()
            if prior:
                db.execute('ROLLBACK')
                return api_response({'imported':0,'already_imported':True, 'previous_count':prior['imported_count']})
            for name, graph in diagrams:
                db.execute('INSERT INTO diagrams VALUES(?,?,?,?,?,?)',(uuid.uuid4().hex,name,graph,1,now,user))
            db.execute('INSERT INTO imports VALUES(?,?,?)',(digest,now,len(diagrams)))
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        finally:
            db.close()
        return api_response({'imported':len(diagrams),'already_imported':False},201)

    @app.route('/nexus-control/gojo/python/api/export', methods=['GET'])
    def atlas_python_export():
        actor()
        with _db(db_path) as db:
            rows = db.execute('SELECT name,graph FROM diagrams ORDER BY name,id').fetchall()
        result = {'schema':'network-atlas-python-backup-v1', 'created':int(time.time()),
                  'diagrams':[{'name':r['name'],'graph':json.loads(r['graph'])} for r in rows]}
        output = json.dumps(result,ensure_ascii=False,indent=2).encode('utf-8')
        response = Response(output,content_type='application/json; charset=utf-8')
        response.headers['Content-Disposition'] = 'attachment; filename="network-atlas-python-backup.json"'
        return no_cache(response)

    @app.route('/nexus-control/gojo/python/api/health', methods=['GET'])
    def atlas_python_health():
        actor()
        with _db(db_path) as db:
            diagrams = db.execute('SELECT COUNT(*) FROM diagrams').fetchone()[0]
        return api_response({'ok':True,'storage':'sqlite','diagrams':diagrams,'types':114})

    @app.errorhandler(InputError)
    def atlas_python_input_error(err):
        return api_response({'error':str(err)},400)
