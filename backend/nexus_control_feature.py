"""ACTIONS-92 v2.2: NEXUS CONTROL — independent full-admin accounts.

No change to SSH or port actions. New switches are appended to the existing
YAML inventory without rewriting unrelated bytes. Python 3.8+.
"""
from __future__ import annotations
import portsec_device_profiles as device_profiles

import copy
import contextlib
import fcntl
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import secrets
import sys
import tempfile
import threading
import time
import zipfile

import nexus_control_vault as nexus_vault
import nexus_yinyang_ssh as yinyang_ssh
import yinyang_multi_auth as multi_auth
import portsec_unified_auth as unified_auth
import catalog_service

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
CONFIG = Path(os.environ.get('NEXUS_CONTROL_CONFIG_DIR', str(BASE / 'config/nexus_control')))
AUTH_PATH = CONFIG / 'nexus_control_auth.json'
USERS_PATH = CONFIG / 'nexus_users.json'
LAYOUT_PATH = CONFIG / 'nexus_layout.json'
AUDIT_PATH = CONFIG / 'nexus_audit.jsonl'
INVENTORY = Path(os.environ.get('NEXUS_CONTROL_INVENTORY', str(BASE / 'ansible/inventory/cisco_devices.yml')))
PAGE_PATH = HERE / 'nexus_control_panel.html'
ASSETS = HERE / 'nexus_control_assets'
SESSION_SECONDS = 30 * 60
SESSION_LOCK = threading.RLock()
CONFIG_LOCK = threading.RLock()
_CATALOG_LOCAL = threading.local()
_sessions = {}
_login_attempts = {}
_SITE_LABELS = {'DM':'Дмитровка','ZH':'Житная','NR':'Нарвская','AKS':'Санаторий','VLG':'Волгоградка','CBZ':'Верхние Поля','GKC':'Больничка','MZH':'Мажоров переулок'}


def _read_json(path, default):
    if not path.is_file():
        return copy.deepcopy(default)
    with path.open('r', encoding='utf-8') as f:
        return json.load(f)


@contextlib.contextmanager
def _configuration_flock():
    if getattr(_CATALOG_LOCAL, "locked", False):
        yield
        return
    # Use the same lock for reads, migration and writes.
    directory = LAYOUT_PATH.parent
    directory.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(directory / '.nexus_control.lock'), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        _CATALOG_LOCAL.locked = True
        yield
    finally:
        _CATALOG_LOCAL.locked = False
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _backup_layout():
    if not LAYOUT_PATH.is_file():
        return
    backup_dir = CONFIG / 'layout_backups'
    backup_dir.mkdir(mode=0o700, exist_ok=True)
    dest = backup_dir / ('nexus_layout_%s_%s.json' % (int(time.time()), secrets.token_hex(3)))
    shutil.copyfile(str(LAYOUT_PATH), str(dest))
    os.chmod(dest, 0o600)
    for old in sorted(backup_dir.glob('nexus_layout_*.json'),key=lambda p:p.stat().st_mtime,reverse=True)[20:]:
        old.unlink()


def _atomic_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix='.' + path.name + '.', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False, sort_keys=True)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try: os.fsync(dir_fd)
        finally: os.close(dir_fd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def _audit(action, detail='', success=True):
    try:
        CONFIG.mkdir(parents=True, exist_ok=True)
        line = json.dumps({'at': int(time.time()), 'action': action,
                           'detail': str(detail)[:180], 'success': bool(success)}, ensure_ascii=False)
        fd = os.open(str(AUDIT_PATH), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (line + '\n').encode('utf-8'))
            os.fsync(fd)
        finally: os.close(fd)
    except OSError:
        pass  # failures are surfaced by route mutation? audit is best-effort


def password_hash(password):
    if not isinstance(password, str) or len(password) < 12 or len(password) > 200:
        raise ValueError('Пароль должен содержать от 12 до 200 символов')
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=16384, r=8, p=1)
    return {'algorithm': 'scrypt', 'n': 16384, 'r': 8, 'p': 1,
            'salt': salt.hex(), 'hash': digest.hex(), 'epoch': secrets.token_hex(8)}


def verify_password(password, record):
    try:
        if not isinstance(password, str) or len(password) > 200 or record.get('algorithm') != 'scrypt':
            return False
        salt = bytes.fromhex(record['salt'])
        expected = bytes.fromhex(record['hash'])
        got = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=16384, r=8, p=1)
        return hmac.compare_digest(expected, got)
    except (ValueError, KeyError, TypeError):
        return False


def setup_password():
    if AUTH_PATH.exists():
        raise ValueError('Пароль уже установлен; используй панель «Смена пароля»')
    print('NEXUS CONTROL: установка первого пароля (не записывается в историю)')
    a = getpass.getpass('Новый пароль (минимум 12 символов): ')
    b = getpass.getpass('Повторите пароль: ')
    if a != b: raise ValueError('Пароли не совпадают')
    record = password_hash(a)
    with CONFIG_LOCK, _configuration_flock():
        if AUTH_PATH.exists(): raise ValueError('Пароль уже установлен')
        _atomic_json(AUTH_PATH, record)
    print('Пароль установлен')


def _catalog():
    return catalog_service.Catalog(INVENTORY, LAYOUT_PATH, _state_from_root)


def _catalog_read():
    with CONFIG_LOCK, _configuration_flock():
        return _catalog().read()


def _site_inventory():
    return _site_inventory_from_root(catalog_service.parse_inventory(_catalog_read()[1]))


def _site_inventory_from_root(root):
    if not isinstance(root, dict) or not isinstance(root.get('cisco_sites'), dict):
        raise ValueError('Неверная структура inventory: нужен cisco_sites')
    data = {}
    for code, devices in root['cisco_sites'].items():
        if not isinstance(devices, list): continue
        data[str(code).upper()] = [
            {'name': str(d.get('name','')), 'host': str(d.get('host','')).strip(), 'vendor': str(d.get('vendor','cisco')).strip().lower()}
            for d in devices if isinstance(d, dict) and d.get('name') and d.get('host')]
    return data


def _initial_groups(site):
    if site == 'DM':
        return [f'{i} этаж' for i in range(1,6)] + ['Башня 4 этаж','Башня 5 этаж']
    if site == 'ZH': return [f'{i} этаж' for i in (3,9,10,11,12,13)]
    if site == 'NR':
        return [f'1 строение · {i} этаж' for i in range(1,10)] + [f'8 строение · {i} этаж' for i in range(1,10)] + ['ГЦГСЭН']
    return []


def _layout_load():
    return catalog_service.parse_layout(_catalog_read()[2])


def _group_for(site, d):
    name = d['name'].upper()
    if site == 'DM':
        m = re.search(r'(?:^|-)TWR-(\d+)(?:-|$)', name)
        if m: return 'Башня ' + m.group(1) + ' этаж'
        toks = name.split('-')
        for ix, tok in enumerate(toks):
            if ix > 1 and tok.isdigit() and 1 <= int(tok) <= 5:
                return tok + ' этаж'
        return None
    if site == 'ZH':
        if 'LAZ' in name:return '3 этаж'
        if '1312' in name:return '13 этаж'
        m = re.search(r'-(3|9|10|11|12|13)-[^-]+$', name)
        return m.group(1)+' этаж' if m else None
    if site == 'NR':
        try: octet = int(d['host'].split('.')[-1])
        except (ValueError,IndexError): return None
        if octet in (150,151,6):return 'ГЦГСЭН'
        building = '1 строение' if (10 <= octet < 100 or octet in (199,2)) else '8 строение'
        floor = 1 if octet in (199,2) else int(str(octet)[-2:][0])
        return f'{building} · {floor} этаж'
    return None


def _automatic_group_name(site, group):
    # Automatic group identity is independent of its editable display title.
    if 'auto_name' in group:
        return group['auto_name']
    for name in _initial_groups(site):
        if group['id'] == 'auto-' + hashlib.sha256((site+name).encode()).hexdigest()[:12]:
            return name
    return group['name']


def _catalog_snapshot():
    """One revision, one projection for NEXUS and its consumers."""
    revision, raw, layout_raw = _catalog_read()
    root = catalog_service.parse_inventory(raw)
    layout = catalog_service.parse_layout(layout_raw)
    return revision, root, layout, _state_from_root(root, layout)


def _legacy_snapshot(strict=False):
    """Stable read of the original files, without SQLite or publication."""
    import yaml
    def read():
        if strict:
            return catalog_service.regular(INVENTORY), catalog_service.regular(LAYOUT_PATH)
        raw = INVENTORY.read_bytes()
        try: layout_raw = LAYOUT_PATH.read_bytes()
        except FileNotFoundError: layout_raw = None
        return raw, layout_raw
    raw, layout_raw = read()
    if (raw, layout_raw) != read():
        raise ValueError('Inventory changed during read')
    root = catalog_service.parse_inventory(raw) if strict else yaml.safe_load(raw)
    layout = catalog_service.parse_layout(layout_raw)
    return raw, layout_raw, root, layout


def catalog_error_code(exc):
    """Fixed diagnostic codes: never expose inventory contents or credentials."""
    import sqlite3
    import yaml
    if isinstance(exc, CatalogPendingError):return 'PENDING_PUBLICATION'
    if isinstance(exc, PermissionError):return 'FILE_PERMISSION'
    if isinstance(exc, FileNotFoundError):return 'FILE_MISSING'
    if isinstance(exc, sqlite3.IntegrityError):return 'INDEX_CONSTRAINT'
    if isinstance(exc, sqlite3.OperationalError):return 'SQLITE_OPERATIONAL'
    if isinstance(exc, sqlite3.DatabaseError):return 'SQLITE_DATABASE'
    if isinstance(exc, yaml.YAMLError):return 'INVALID_YAML'
    if isinstance(exc, ValueError):
        if str(exc)=='Внешнее изменение групп: требуется сверка каталога':return 'LAYOUT_CONFLICT'
        if str(exc)=='NEXUS/MAP source mismatch':return 'SOURCE_MISMATCH'
        return 'CATALOG_VALIDATION'
    if isinstance(exc, OSError):return 'FILE_IO'
    return 'CATALOG_UNAVAILABLE'


class CatalogPendingError(ValueError):
    pass


def _check_pending_for_display():
    """If a pending publication is known, do not mix the two projections."""
    import sqlite3
    path = LAYOUT_PATH.parent / 'catalog.sqlite3'
    if path.is_symlink():
        raise ValueError('Unsafe catalog path')
    if not path.is_file():
        if any(Path(str(path)+suffix).exists() for suffix in ('-wal','-shm','-journal')):
            raise CatalogPendingError('Catalog journal without database')
        return
    try:
        db = sqlite3.connect(path.resolve().as_uri()+'?mode=ro', uri=True, timeout=1)
        try:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pending'").fetchone():
                if db.execute('SELECT 1 FROM pending LIMIT 1').fetchone():
                    raise CatalogPendingError('Pending catalog publication')
        finally: db.close()
    except sqlite3.Error:
        # The files can still be displayed as unconfirmed, read-only data.
        # Never clear or rewrite an unreadable database here.
        pass


def catalog_for_map(logger):
    """NEXUS owns the projection. Map never reads its own SQLite index.

    Return only a single coherent projection, with explicit provenance.
    Raw root is internal, never serialized by the map API.
    """
    try:
        revision, root, layout, sites = _catalog_snapshot()
        return revision, root, sites, 'catalog', None
    except Exception as exc:
        issue = catalog_error_code(exc)
        logger.warning('NEXUS map catalog unavailable: %s', issue)
    # The normal writer lock prevents reading a partially published pair.
    # Failure to obtain it is a genuine unavailable state, not permission to write.
    with CONFIG_LOCK, _configuration_flock():
        _check_pending_for_display()
        raw, layout_raw, root, layout = _legacy_snapshot(strict=True)
        sites = _state_from_root(root, layout)
        for site in sites:
            hosts = [d['host'] for d in site['devices']]
            if len(hosts) != len(set(hosts)):
                raise ValueError('Ambiguous device host in inventory')
        return None, root, sites, 'files', issue


def public_state():
    return _catalog_snapshot()[3]


def _state_from_root(root, layout):
    inventory = _site_inventory_from_root(root)
    out = []
    keys = sorted(set(inventory) | set(layout['sites']))
    for site in keys:
        saved = layout['sites'].get(site, {})
        groups = copy.deepcopy(saved.get('groups', []))
        existing = {g['name'] for g in groups}
        if not saved.get('customized'):
            for n in _initial_groups(site):
                if n not in existing:
                    groups.append({'id': 'auto-' + hashlib.sha256((site+n).encode()).hexdigest()[:12], 'name': n, 'hosts': []})
        devices = inventory.get(site, [])
        by_host = {d['host']:d for d in devices}
        manually = {h for g in groups for h in g.get('hosts',[])} | set(saved.get('unassigned_hosts', []))
        for g in groups:
            assigned = [by_host[h] for h in dict.fromkeys(g.get('hosts',[])) if h in by_host]
            if g.get('auto_infer', g['id'].startswith('auto-') or not g.get('hosts')):
                assigned += [d for d in devices if d['host'] not in manually and _group_for(site,d) == _automatic_group_name(site,g)]
            g['devices'] = assigned
            g['count'] = len(assigned)
        out.append({'code':site,'label':saved.get('label', _SITE_LABELS.get(site,site)),
                    'groups':groups,'devices':devices,'count':len(devices),
                    'virtual':site not in inventory})
    return out


def _validate_str(value, what, limit=64):
    if not isinstance(value, str):raise ValueError(what+': требуется текст')
    s = value.strip()
    if not 1 <= len(s) <= limit or any(ord(c) < 32 for c in s):
        raise ValueError(what+': недопустимая длина или символы')
    return s


# ACTIONS-92 v2.1: only existing, block-form site lists can be updated.
# The new record is appended to the YAML text: existing comments, credentials,
# anchors and formatting are not rewritten by PyYAML's serializer.
VENDORS = {'cisco', 'huawei', 'extreme'}
_RFC1918 = tuple(ipaddress.ip_network(x) for x in
                 ('198.51.100.2/8', '198.51.100.3/12', '198.51.100.4/16'))


def _new_device_record(body):
    name = _validate_str(body.get('name'), 'Имя коммутатора', 70)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{1,69}', name):
        raise ValueError('Имя: латинские буквы, цифры, точка, дефис, подчёркивание')
    ip_text = _validate_str(body.get('host'), 'IP коммутатора', 45)
    try:
        addr = ipaddress.IPv4Address(ip_text)
    except ipaddress.AddressValueError:
        raise ValueError('Нужен корректный IPv4 адрес')
    if not any(addr in network for network in _RFC1918):
        raise ValueError('Разрешён только внутренний IPv4 адрес (RFC1918)')
    user = _validate_str(body.get('user'), 'SSH-логин', 60)
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.@-]{0,59}', user):
        raise ValueError('Недопустимый формат SSH-логина')
    vendor = str(body.get('vendor', '')).strip().lower()
    if vendor not in VENDORS:
        raise ValueError('Выбери производителя: Cisco, Huawei или Extreme')
    return {'name': name, 'host': str(addr), 'user': user, 'vendor': vendor}


def _append_inventory_record(raw, site, record):
    import yaml
    original = yaml.safe_load(raw) or {}
    if (not isinstance(original, dict) or
            not isinstance(original.get('cisco_sites'), dict) or
            (site in original['cisco_sites'] and not isinstance(original['cisco_sites'][site],list))):
        raise ValueError('Неверная структура inventory')
    for site_code, devices in original['cisco_sites'].items():
        for device in devices or []:
            if not isinstance(device, dict):
                raise ValueError('Inventory содержит неизвестный тип записи')
            if str(device.get('host', '')).strip() == record['host']:
                raise ValueError('IP уже используется: ' + str(site_code))
            if str(device.get('name', '')).casefold() == record['name'].casefold():
                raise ValueError('Имя уже используется: ' + str(site_code))
    # AST composer supplies the exact line after the final device of the site.
    tree = yaml.compose(raw.decode('utf-8'))
    if not isinstance(tree, yaml.nodes.MappingNode):
        raise ValueError('Нестандартный формат inventory')
    sites_node = next((v for k, v in tree.value if k.value == 'cisco_sites'), None)
    if not isinstance(sites_node, yaml.nodes.MappingNode):
        raise ValueError('Не найден cisco_sites')
    seq = next((v for k, v in sites_node.value if k.value == site), None)
    if site not in original['cisco_sites'] or original['cisco_sites'][site] == []:
        if not re.fullmatch(r'[A-Z0-9_]{2,12}',site) or sites_node.flow_style:
            raise ValueError('Нестандартная структура объекта')
        text=raw.decode('utf-8')
        def block(indent):
            return (' '*indent+'- name: '+json.dumps(record['name'])+'\n'+
                ''.join(' '*(indent+2)+k+': '+json.dumps(record[k])+'\n' for k in ('host','user','vendor','ssh_profile_id') if k in record))
        if site not in original['cisco_sites']:
            if not sites_node.value:raise ValueError('Нужен блочный cisco_sites')
            indent=sites_node.value[0][0].start_mark.column
            end=sites_node.end_mark.index
            line_start=text.rfind('\n',0,end)+1
            offset=line_start if not text[line_start:end].strip() else end
            prefix=text[:offset]
            if prefix and not prefix.endswith('\n'):prefix+='\n'
            updated=(prefix+' '*indent+catalog_service.yaml_site_key(site)+':\n'+block(indent+2)+text[offset:]).encode('utf-8')
        else:
            key=next(k for k,v in sites_node.value if k.value==site)
            if seq is None or not isinstance(seq,yaml.nodes.SequenceNode) or not seq.flow_style:
                raise ValueError('Неподдерживаемый пустой список')
            a,b=seq.start_mark.index,seq.end_mark.index
            # Preserve trailing inline comment on the site header.
            eol=text.find('\n',b);eol=len(text) if eol<0 else eol
            updated=(text[:a].rstrip(' ')+text[b:eol]+'\n'+block(key.start_mark.column+2)+text[eol+1:]).encode('utf-8')
        expected=copy.deepcopy(original);expected['cisco_sites'][site]=[record]
        if yaml.safe_load(updated)!=expected:raise ValueError('Проверка целостности inventory не пройдена')
        return updated
    if (not isinstance(seq, yaml.nodes.SequenceNode) or
            seq.flow_style or not seq.value):
        raise ValueError('Для добавления требуется непустой блочный список устройств объекта')
    indent = seq.start_mark.column
    if indent < 2 or indent > 12 or not isinstance(seq.value[0], yaml.nodes.MappingNode):
        raise ValueError('Нестандартный отступ или формат списка объектов')
    lines = raw.decode('utf-8').splitlines(keepends=True)
    line_index = seq.end_mark.line
    line_start = sum(len(x) for x in lines[:line_index])
    # For a following site key use the start of its line; for an EOF
    # flow-style record use the end of that last record instead.
    offset = (line_start if not raw.decode('utf-8')[line_start:seq.end_mark.index].strip()
              else seq.end_mark.index)
    block = (' ' * indent + '- name: ' + json.dumps(record['name'],ensure_ascii=False) + '\n' +
             ' ' * (indent+2) + 'host: ' + json.dumps(record['host']) + '\n' +
             ' ' * (indent+2) + 'user: ' + json.dumps(record['user']) + '\n' +
             ' ' * (indent+2) + 'vendor: ' + json.dumps(record['vendor']) + '\n' +
             (' ' * (indent+2) + 'ssh_profile_id: ' + json.dumps(record['ssh_profile_id']) + '\n' if 'ssh_profile_id' in record else ''))
    # If there was no trailing line break, finish previous line before appending.
    before, after = raw.decode('utf-8')[:offset], raw.decode('utf-8')[offset:]
    if before and not before.endswith('\n'):
        before += '\n'
    updated = (before + block + after).encode('utf-8')
    parsed = yaml.safe_load(updated)
    expected = copy.deepcopy(original)
    expected['cisco_sites'][site].append(record)
    if parsed != expected:
        raise ValueError('Проверка целостности inventory не пройдена; запись отменена')
    return updated


def _delete_inventory_record(raw, site, host):
    import yaml
    original=catalog_service.parse_inventory(raw)
    rows=original['cisco_sites']
    matches=[(code,i) for code,devices in rows.items() for i,d in enumerate(devices) if str(d.get('host','')).strip()==host]
    if len(matches)!=1 or matches[0][0]!=site:raise ValueError('IP отсутствует или неоднозначен в Inventory')
    idx=matches[0][1];text=raw.decode('utf-8');tree=yaml.compose(text)
    sites_node=next(v for k,v in tree.value if k.value=='cisco_sites')
    seq=next(v for k,v in sites_node.value if k.value==site)
    if not isinstance(seq,yaml.nodes.SequenceNode) or seq.flow_style:raise ValueError('Неподдерживаемый формат списка Inventory')
    # Delete one sequence record only. All other bytes outside its span remain unchanged.
    indent=seq.start_mark.column
    def start_of(node):
        x=node.start_mark.index;start=text.rfind('\n',0,x)+1
        if not re.fullmatch(r' {'+str(indent)+r'}- *',text[start:x]):raise ValueError('Нестандартная запись Inventory')
        return start
    start=start_of(seq.value[idx]);end=None
    if idx+1<len(seq.value):end=start_of(seq.value[idx+1])
    else:
        x=seq.end_mark.index;line=text.rfind('\n',0,x)+1
        end=line if not text[line:x].strip() else x
    if end<=start:raise ValueError('Неверные границы записи Inventory')
    replacement=' '*max(indent, next(k.start_mark.column for k,v in sites_node.value if k.value==site)+2)+'[]\n' if len(seq.value)==1 else ''
    updated=(text[:start]+replacement+text[end:]).encode('utf-8')
    expected=copy.deepcopy(original);del expected['cisco_sites'][site][idx]
    if catalog_service.parse_inventory(updated)!=expected:raise ValueError('Проверка целостности удаления не пройдена')
    return updated


def _rename_inventory_record(raw, site, host, name):
    import yaml
    name = _validate_str(name, 'Имя коммутатора', 70)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{1,69}', name):
        raise ValueError('Имя: латинские буквы, цифры, точка, дефис, подчёркивание')
    text = raw.decode('utf-8')
    original = yaml.safe_load(text)
    rows = original['cisco_sites']
    matches = [i for i,d in enumerate(rows.get(site, [])) if str(d.get('host','')).strip() == host]
    if len(matches) != 1:
        raise ValueError('Коммутатор не найден или IP неоднозначен')
    idx = matches[0]
    for code, devices in rows.items():
        for i,d in enumerate(devices):
            if (code,i) != (site,idx) and str(d.get('name','')).casefold() == name.casefold():
                raise ValueError('Имя уже используется: '+str(code))
    tree = yaml.compose(text)
    sites_node = next(v for k,v in tree.value if k.value=='cisco_sites')
    devices_node = next(v for k,v in sites_node.value if k.value==site)
    name_nodes = [v for k,v in devices_node.value[idx].value if k.value=='name']
    if len(name_nodes) != 1 or not isinstance(name_nodes[0],yaml.ScalarNode):
        raise ValueError('Неоднозначное поле имени в Inventory')
    node = name_nodes[0]
    # Replace only scalar bytes; semantic comparison rejects shared aliases,
    # duplicate/merged keys or unexpected changes outside the selected name.
    updated = (text[:node.start_mark.index]+json.dumps(name,ensure_ascii=False)+text[node.end_mark.index:]).encode('utf-8')
    expected = copy.deepcopy(original)
    # A separately copied record avoids mutating YAML aliases in expected.
    expected['cisco_sites'][site][idx] = dict(rows[site][idx],name=name)
    actual = yaml.safe_load(updated)
    if actual != expected or any(actual['cisco_sites'][code] != devices for code,devices in rows.items() if code != site) or any(actual['cisco_sites'][site][i] != d for i,d in enumerate(rows[site]) if i != idx):
        raise ValueError('Проверка целостности Inventory не пройдена')
    return updated


def _edit_target(root,site,host,record=None):
    rows=root['cisco_sites']
    matches=[(code,i,d) for code,devices in rows.items() for i,d in enumerate(devices) if str(d.get('host','')).strip()==host]
    if len(matches)!=1 or matches[0][0]!=site:raise ValueError('IP отсутствует или неоднозначен в Inventory')
    _,idx,device=matches[0]
    if record is not None:
        for code,devices in rows.items():
            for i,d in enumerate(devices):
                if (code,i)!=(site,idx) and (str(d.get('host','')).strip()==record['host'] or str(d.get('name','')).casefold()==record['name'].casefold()):raise ValueError('Имя или IP уже используется')
    return idx,device


def _edit_inventory_record(raw,site,host,record,profile_id=None):
    import yaml
    root=catalog_service.parse_inventory(raw)
    idx,previous=_edit_target(root,site,host,record)
    updates={k:record[k] for k in ('name','host','user') if str(previous.get(k,''))!=record[k]}
    if profile_id is not None:updates['ssh_profile_id']=profile_id
    if not updates:return raw
    text=raw.decode('utf-8');tree=yaml.compose(text)
    sites_node=next(v for k,v in tree.value if k.value=='cisco_sites')
    seq=next(v for k,v in sites_node.value if k.value==site)
    node=seq.value[idx]
    if not isinstance(node,yaml.nodes.MappingNode) or node.flow_style or seq.flow_style:raise ValueError('Неподдерживаемая запись Inventory')
    spans=[];insert=[]
    for key,value in updates.items():
        found=[v for k,v in node.value if k.value==key]
        if not found:insert.append((key,value));continue
        if len(found)!=1 or not isinstance(found[0],yaml.nodes.ScalarNode):raise ValueError('Неоднозначное поле Inventory')
        v=found[0];spans.append((v.start_mark.index,v.end_mark.index,json.dumps(value,ensure_ascii=False)))
    if insert:
        first=node.value[0][0];pos=first.start_mark.index
        if first.start_mark.line!=node.start_mark.line:raise ValueError('Нестандартный формат Inventory')
        indent=' '*first.start_mark.column
        spans.append((pos,pos,''.join(k+': '+json.dumps(v,ensure_ascii=False)+'\n'+indent for k,v in insert)))
    for a,b,v in sorted(spans,reverse=True):text=text[:a]+v+text[b:]
    updated=text.encode('utf-8');expected=copy.deepcopy(root)
    expected['cisco_sites'][site][idx]=dict(previous,**updates)
    if catalog_service.parse_inventory(updated)!=expected:raise ValueError('Проверка целостности редактирования не пройдена')
    return updated


def _edit_request(root,site,body):
    host=_validate_str(body.get('host'),'Текущий IP',45)
    _,old=_edit_target(root,site,host)
    record=_new_device_record({'host':body.get('new_host'),'name':body.get('name'),'user':body.get('user'),'vendor':old.get('vendor','cisco')})
    _edit_target(root,site,host,record)
    changed=record['host']!=host or record['user']!=str(old.get('user',''))
    return host,old,record,changed


def _edit_group_membership(root,old_layout,sites,site,host,new_host,groups,obj):
    current=next(x for x in _state_from_root(root,old_layout) if x['code']==site)
    membership=[g['id'] for g in current['groups'] if any(d['host']==host for d in g['devices'])]
    if len(membership)>1:raise ValueError('Неоднозначная привязка к группе')
    for saved in sites.values():
        for g in saved.get('groups',[]):
            if host in g.get('hosts',[]) or new_host in g.get('hosts',[]):
                g.setdefault('auto_infer',g['id'].startswith('auto-') or not g.get('hosts'))
                g['hosts']=[h for h in g['hosts'] if h not in (host,new_host)]
        if 'unassigned_hosts' in saved:saved['unassigned_hosts']=[h for h in saved['unassigned_hosts'] if h not in (host,new_host)]
    if membership:
        target=next(g for g in groups if g['id']==membership[0])
        if not target.get('hosts') and not target['id'].startswith('auto-'):target.setdefault('auto_infer',True)
        target.setdefault('hosts',[]).append(new_host)
    else:obj['unassigned_hosts']=sorted(set(obj.get('unassigned_hosts',[]))|{new_host})


def _edit_inventory_device(body,site,root,layout,sites,obj,groups,expected,enrollment):
    host,old,record,changed=_edit_request(root,site,body)
    profile_id=None
    if enrollment is not None:
        if not isinstance(enrollment,tuple) or len(enrollment)!=5 or enrollment[:4]!=(site,host,record,expected[0]):raise ValueError('SSH-проверка не соответствует редактированию')
        profile_id=enrollment[4];device_profiles.load_record(dict(record,ssh_profile_id=profile_id))
    elif changed or body.get('ssh_password'):raise ValueError('Изменение IP или логина требует новой SSH-проверки')
    before=expected[1];updated=_edit_inventory_record(before,site,host,record,profile_id)
    if updated!=before:
        _edit_group_membership(root,catalog_service.parse_layout(expected[2]),sites,site,host,record['host'],groups,obj)
        _commit_inventory_layout(before,updated,layout,expected)
        _audit('device_edit',site+' '+host+' -> '+record['host'])
    return public_state()


def _write_inventory_atomic(before, updated):
    if INVENTORY.is_symlink():
        raise ValueError('Запись в символьную ссылку inventory запрещена')
    if INVENTORY.read_bytes() != before:
        raise ValueError('Inventory изменён другим процессом; повтори операцию')
    oldstat = INVENTORY.stat()
    backup_dir = CONFIG / 'inventory_backups'
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = backup_dir / ('cisco_devices_%d_%s.yml' % (int(time.time()),secrets.token_hex(4)))
    # Backup is private, fsynced and immutable to the caller's regular edits.
    fd = os.open(str(backup), os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(before);f.flush();os.fsync(f.fileno())
    except BaseException:
        with contextlib.suppress(FileNotFoundError):backup.unlink()
        raise
    fd, tmp = tempfile.mkstemp(prefix='.cisco_devices.nexus.',suffix='.tmp',dir=str(INVENTORY.parent))
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(updated);f.flush();os.fsync(f.fileno())
        os.chmod(tmp, oldstat.st_mode & 0o777)
        # Never replace a root-owned inventory with a service-owned file.
        if (os.stat(tmp).st_uid, os.stat(tmp).st_gid)!=(oldstat.st_uid,oldstat.st_gid):
            os.chown(tmp, oldstat.st_uid, oldstat.st_gid)
        if INVENTORY.read_bytes() != before:
            raise ValueError('Inventory изменён во время записи; повтори операцию')
        os.replace(tmp, INVENTORY)
        dirfd = os.open(str(INVENTORY.parent),os.O_RDONLY)
        try:os.fsync(dirfd)
        finally:os.close(dirfd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    # Retain the 20 most recent full backup files.
    for old in sorted(backup_dir.glob('cisco_devices_*.yml'),
                      key=lambda x:x.stat().st_mtime,reverse=True)[20:]:
        old.unlink()
    return backup


def _commit_inventory_layout(before, updated, layout, expected=None):
    def writer(old, new):
        if _catalog().live()!=old:raise ValueError('Каталог изменился, повтори операцию')
        _backup_layout()
        if old[0] != new[0]:
            _write_inventory_atomic(old[0], new[0])
        if old[1] != new[1]:
            if catalog_service.regular(LAYOUT_PATH)!=old[1]:raise ValueError('Группы изменились, повтори операцию')
            catalog_service.replace_file(LAYOUT_PATH, new[1])
    return _catalog().commit(before, updated, layout, writer, expected=expected)


def _create_inventory_device(body, site, obj, groups, expected, enrollment):
    group_id = str(body.get('group',''))
    group = next((g for g in groups if g.get('id')==group_id), None)
    if group_id and group is None:raise ValueError('Группа не найдена')
    record = _new_device_record(body)
    if not isinstance(enrollment,tuple) or len(enrollment)!=3 or enrollment[0]!=site or enrollment[1]!=record:
        raise ValueError('Добавление разрешено только после успешной SSH-проверки')
    record['ssh_profile_id']=enrollment[2]
    device_profiles.load_record(record)
    before = expected[1]
    updated = _append_inventory_record(before, site, record)
    if group is not None:
        group.setdefault('auto_infer', group['id'].startswith('auto-') or not group.get('hosts'))
        group.setdefault('hosts', []).append(record['host'])
    _commit_inventory_layout(before, updated, body['_prepared_layout'], expected)
    _audit('device_create',site+' '+record['name']+' '+record['vendor'])
    return record


class CatalogConflict(ValueError):
    pass

def change_layout(action, body, enrollment=None):
    """Atomic structure edits and checked Inventory updates."""
    with CONFIG_LOCK, _configuration_flock():
        expected = _catalog_read()
        if 'revision' in body and (type(body['revision']) is not int or body['revision']!=expected[0]):
            raise CatalogConflict('Каталог обновился. Закрой форму и повтори действие.')
        before = expected[1]
        root = catalog_service.parse_inventory(before)
        layout = catalog_service.parse_layout(expected[2])
        sites = layout['sites']
        inventory = _site_inventory_from_root(root)
        site = str(body.get('site','')).strip().upper()
        if action == 'site_add':
            site = _validate_str(body.get('code'), 'Код объекта', 12).upper()
            if not re.fullmatch(r'[A-Z0-9_]{2,12}', site):raise ValueError('Код объекта: латинские буквы, цифры, _')
            if site in sites or site in inventory:raise ValueError('Объект уже существует')
            sites[site] = {'label':_validate_str(body.get('name'),'Имя объекта'),'groups':[], 'customized':True}
        else:
            if site not in sites and site not in inventory:raise ValueError('Объект не найден')
            obj = sites.setdefault(site, {'label':_SITE_LABELS.get(site,site),'groups':[], 'customized':False})
            groups = obj.setdefault('groups',[])
            # Materialize defaults on first edit so automatic floor groups remain
            # editable and do not disappear when a custom button is added.
            if action.startswith('group_') or action.startswith('device_'):
                if not obj.get('customized'):
                    have={g['name'] for g in groups}
                    for name in _initial_groups(site):
                        if name not in have:
                            groups.append({'id':'auto-'+hashlib.sha256((site+name).encode()).hexdigest()[:12],
                                           'name':name, 'hosts':[]})
                    obj['customized']=True
            if action == 'device_create':
                body['_prepared_layout'] = layout
                _create_inventory_device(body, site, obj, groups, expected, enrollment)
                return public_state()
            if action == 'device_edit':
                return _edit_inventory_device(body,site,root,layout,sites,obj,groups,expected,enrollment)
            if action == 'device_rename':
                host = _validate_str(body.get('host'),'IP коммутатора',45)
                updated = _rename_inventory_record(before,site,host,body.get('name'))
                # Freeze any existing automatic membership before changing the name.
                current = next(x for x in _state_from_root(root,catalog_service.parse_layout(expected[2])) if x['code']==site)
                for old_group in current['groups']:
                    if any(d['host']==host for d in old_group['devices']):
                        target = next(g for g in groups if g['id']==old_group['id'])
                        if not target.get('hosts') and not target['id'].startswith('auto-'):
                            target['auto_infer'] = True
                        if host not in target.setdefault('hosts',[]):target['hosts'].append(host)
                if not any(d['host']==host for g in current['groups'] for d in g['devices']):
                    obj['unassigned_hosts'] = sorted(set(obj.get('unassigned_hosts',[])) | {host})
                if updated != before:
                    _commit_inventory_layout(before,updated,layout,expected)
                _audit(action,site+' '+host)
                return public_state()
            if action == 'site_rename':obj['label'] = _validate_str(body.get('name'),'Имя объекта')
            elif action == 'group_add':
                name = _validate_str(body.get('name'),'Кнопка')
                if any(g['name'].casefold()==name.casefold() for g in groups):raise ValueError('Кнопка уже существует')
                groups.append({'id': secrets.token_hex(6),'name':name,'hosts':[]})
            elif action in ('group_rename','group_delete','group_move','device_assign','device_remove'):
                gid = str(body.get('group',''))
                group = next((g for g in groups if g['id']==gid),None)
                if not group and not (action == 'device_remove' and not gid):raise ValueError('Выбери пользовательскую кнопку (не системную)')
                if action == 'group_rename':
                    name = _validate_str(body.get('name'),'Кнопка')
                    if any(g is not group and g['name'].casefold()==name.casefold() for g in groups):raise ValueError('Кнопка уже существует')
                    group.setdefault('auto_name',_automatic_group_name(site,group))
                    group['name']=name
                elif action == 'group_delete': groups.remove(group)
                elif action == 'group_move':
                    if body.get('direction') not in ('up','down'):raise ValueError('Неверное направление')
                    delta = -1 if body.get('direction') == 'up' else 1
                    idx = groups.index(group)
                    nxt = idx + delta
                    if 0 <= nxt < len(groups):groups[idx],groups[nxt]=groups[nxt],groups[idx]
                else:
                    host = _validate_str(body.get('host'),'IP коммутатора', 45)
                    if host not in {d['host'] for d in inventory.get(site, [])}:
                        raise ValueError('Коммутатор отсутствует в inventory объекта')
                    if action == 'device_assign':
                        for g in groups:
                            g.setdefault('auto_infer', g['id'].startswith('auto-') or not g.get('hosts'))
                            g['hosts'] = [h for h in g.get('hosts',[]) if h != host]
                        group['hosts'].append(host)
                        obj['unassigned_hosts'] = sorted(set(obj.get('unassigned_hosts', [])) - {host})
                    else:
                        current_site=next(x for x in _state_from_root(root,catalog_service.parse_layout(expected[2])) if x['code']==site)
                        if gid and not any(d['host']==host for g in current_site['groups'] if g['id']==gid for d in g['devices']):
                            raise ValueError('Коммутатор не принадлежит группе')
                        if body.get('confirm_inventory_delete') is not True:raise ValueError('Подтвердите удаление коммутатора из Inventory')
                        updated=_delete_inventory_record(before,site,host)
                        for saved in sites.values():
                            for g in saved.get('groups',[]):
                                if host in g.get('hosts',[]):
                                    g.setdefault('auto_infer',g['id'].startswith('auto-') or not g.get('hosts'))
                                    g['hosts']=[h for h in g['hosts'] if h!=host]
                            if host in saved.get('unassigned_hosts',[]):saved['unassigned_hosts']=[h for h in saved['unassigned_hosts'] if h!=host]
                        _commit_inventory_layout(before,updated,layout,expected)
                        _audit(action,site+' '+host)
                        return public_state()
            else:raise ValueError('Неизвестное действие')
        _commit_inventory_layout(before, before, layout, expected)
        _audit(action, site)
        return public_state()



# ACTIONS-92 v2.2: Additional administrators, stored apart from the original
# password-only administrator. Neither AUTH_PATH nor any existing user data are
# rewritten during installation. A secondary administrator has full NEXUS
# CONTROL privileges but cannot create, disable or delete administrator accounts.
_USERNAME = re.compile(r'^[a-z][a-z0-9_.-]{2,31}$')
_MAX_USERS = 30

def _read_users():
    data = _read_json(USERS_PATH, {'version': 1, 'users': {}})
    if not isinstance(data, dict) or not isinstance(data.get('users'), dict):
        raise ValueError('Повреждён реестр администраторов')
    return data

def _safe_users():
    data = _read_users()['users']
    return [dict(username=name, enabled=(record.get('enabled') is True),
                 role='administrator', created_at=record.get('created_at'))
            for name, record in sorted(data.items())]

def _new_username(value):
    if not isinstance(value, str):
        raise ValueError('Введите логин')
    name = value.strip().lower()
    if not _USERNAME.fullmatch(name) or name in ('admin', 'root', 'primary', 'administrator'):
        raise ValueError('Логин: 3–32 символа, строчные латинские буквы, цифры, . _ -; имя admin зарезервировано')
    return name

def _edit_users(action, data):
    with CONFIG_LOCK, _configuration_flock():
        store = _read_users()
        users = store['users']
        name = _new_username(data.get('username'))
        if action == 'create':
            if name in users:
                raise ValueError('Такой логин уже существует')
            if len(users) >= _MAX_USERS:
                raise ValueError('Достигнут лимит 30 учётных записей')
            if data.get('password') != data.get('confirm'):
                raise ValueError('Пароли не совпадают')
            rec = password_hash(data.get('password'))
            rec.update({'enabled': True, 'created_at': int(time.time())})
            users[name] = rec
        elif action in ('disable', 'enable', 'delete', 'reset_password'):
            if name not in users:
                raise ValueError('Учётная запись не найдена')
            if action == 'delete':
                del users[name]
            elif action in ('disable', 'enable'):
                users[name]['enabled'] = (action == 'enable')
                users[name]['epoch'] = secrets.token_hex(8)
            elif action == 'reset_password':
                if data.get('password') != data.get('confirm'):
                    raise ValueError('Пароли не совпадают')
                changed = password_hash(data.get('password'))
                users[name].update(changed)
        else:
            raise ValueError('Неизвестное действие')
        _atomic_json(USERS_PATH, store)
    _audit('user_' + action, name)
    return _safe_users()

def register_nexus_control(app):
    from flask import abort, g, jsonify, redirect, request, send_file

    def signed_in():
        token = request.cookies.get('nexus_admin', '')
        if not token:
            return None
        with SESSION_LOCK:
            session = _sessions.get(token)
            if not session:
                return None
            if session['expires'] < time.monotonic():
                _sessions.pop(token, None)
                return None
            username = session.get('username', 'admin')
            try:
                if username == 'admin':
                    record = _read_json(AUTH_PATH, {})
                else:
                    record = _read_users()['users'].get(username)
                    if not record or record.get('enabled') is not True:
                        _sessions.pop(token, None)
                        return None
                if not record or not hmac.compare_digest(session['epoch'], record['epoch']):
                    _sessions.pop(token, None)
                    return None
            except (OSError, ValueError, KeyError, TypeError):
                return None
            return session

    def require():
        session = signed_in()
        if session is None:
            abort(401)
        g.nexus_actor = session.get('username', 'admin')
        return session

    def require_primary():
        session = require()
        if session.get('username', 'admin') != 'admin':
            abort(403)
        return session

    def require_csrf(primary=False):
        session = require_primary() if primary else require()
        if not hmac.compare_digest(request.headers.get('X-CSRF-Token', ''), session['csrf']):
            abort(403)
        if not request.is_json:
            abort(415)
        if request.content_length is not None and request.content_length > 8192:
            abort(413)
        return session

    def response_json(data, status=200):
        response = jsonify(data)
        response.status_code = status
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    # ACTIONS-94: journal durable BEGIN before mutation; record outcome afterward.
    # A failed BEGIN stops mutation, avoiding successful untraceable writes.
    _mutations = {
        '/api/nexus-control/login', '/api/nexus-control/logout',
        '/api/nexus-control/change', '/api/nexus-control/users',
        '/api/nexus-control/change-password',
        '/api/nexus-control/backup/create', '/api/nexus-control/backup/restore',
        '/api/nexus-control/operator/change',
    }

    @app.before_request
    def nexus_journal_begin():
        if request.method != 'POST' or request.path not in _mutations:
            return None
        g.nexus_journal_mutation = True
        details = {'method': 'POST'}
        # Explicit allowlist: never log passwords, credentials, tokens or bodies.
        body = request.get_json(silent=True) if request.is_json and (request.content_length is None or request.content_length <= 8192) else None
        if isinstance(body, dict):
            for key in ('action', 'site', 'group', 'host', 'username'):
                if isinstance(body.get(key), str):
                    details[key] = body[key][:80]
        try:
            nexus_vault.append_event(request.path.rsplit('/', 1)[-1], 'pending',
                                      remote=request.remote_addr or '', details=details)
        except OSError:
            return response_json({'error': 'Журнал недоступен. Изменения запрещены.'}, 503)

    @app.after_request
    def nexus_journal_complete(response):
        if not getattr(g, 'nexus_journal_mutation', False):
            return response
        try:
            status = 'success' if response.status_code < 400 else (
                'denied' if response.status_code in (401, 403, 415, 429) else 'error')
            nexus_vault.append_event(request.path.rsplit('/', 1)[-1], status,
                                      actor=getattr(g, 'nexus_actor', 'unauthenticated'),
                                      remote=request.remote_addr or '',
                                      details={'http_status': response.status_code})
        except OSError:
            # BEGIN is already durable. Leave it pending rather than claiming success.
            app.logger.exception('NEXUS journal: unable to append outcome')
        return response

    @app.route('/api/nexus-control/journal', methods=['GET'])
    def nexus_journal_list():
        require()
        try:
            data = nexus_vault.list_events(
                page=request.args.get('page', '1'), per_page=20,
                search=request.args.get('search', ''), status=request.args.get('status', ''),
                after=request.args.get('after', ''), before=request.args.get('before', ''))
            return response_json(data)
        except (ValueError, OverflowError):
            return response_json({'error': 'Некорректные параметры фильтра'}, 400)

    @app.route('/api/nexus-control/journal/export', methods=['GET'])
    def nexus_journal_export():
        session = require()
        try:
            data = nexus_vault.export_csv(
                search=request.args.get('search', ''), status=request.args.get('status', ''),
                after=request.args.get('after', ''), before=request.args.get('before', ''))
        except (ValueError, OverflowError):
            return response_json({'error': 'Некорректные параметры экспорта'}, 400)
        nexus_vault.append_event('journal_export', 'success',
                                 actor=session.get('username', 'admin'),
                                 remote=request.remote_addr or '')
        response = app.response_class(data, mimetype='text/csv; charset=utf-8')
        response.headers['Content-Disposition'] = 'attachment; filename="nexus-journal.csv"'
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    @app.route('/api/nexus-control/backups', methods=['GET'])
    def nexus_backups_list():
        require_primary()
        return response_json(nexus_vault.status())

    @app.route('/api/nexus-control/backup/create', methods=['POST'])
    def nexus_backup_create():
        session = require_csrf(primary=True)
        try:
            backup = nexus_vault.create_backup('manual')
            return response_json({'ok': True, 'backup': backup})
        except (OSError, ValueError, zipfile.BadZipFile):
            app.logger.exception('NEXUS backup creation failed')
            return response_json({'error': 'Не удалось создать резервную копию'}, 503)

    @app.route('/api/nexus-control/backup/download/<backup_id>', methods=['GET'])
    def nexus_backup_download(backup_id):
        session = require_primary()
        try:
            path = nexus_vault.get_download(backup_id)
        except (ValueError, OSError, zipfile.BadZipFile, KeyError):
            return response_json({'error': 'Резервная копия недоступна или повреждена'}, 404)
        nexus_vault.append_event('backup_download', 'success',
                                 actor=session.get('username', 'admin'),
                                 remote=request.remote_addr or '')
        resp = send_file(str(path), as_attachment=True, download_name=path.name,
                         mimetype='application/zip', conditional=False)
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @app.route('/api/nexus-control/backup/restore', methods=['POST'])
    def nexus_backup_restore():
        session = require_csrf(primary=True)
        body = request.get_json(silent=True) or {}
        if body.get('confirmation') != 'ВОССТАНОВИТЬ':
            return response_json({'error': 'Требуется явное подтверждение восстановления'}, 400)
        try:
            result = nexus_vault.restore_backup(str(body.get('backup_id', '')))
            return response_json(result)
        except (ValueError, OSError, zipfile.BadZipFile, KeyError):
            app.logger.exception('NEXUS restore failed')
            return response_json({'error': 'Восстановление не выполнено; проверь журнал сервера'}, 503)

    @app.route('/nexus-control/assets/<name>', methods=['GET'])
    def nexus_control_asset(name):
        if name not in ('entry.js', 'panel.js', 'panel.css', 'gojo_button.png', 'gojo_room.css', 'gojo_room.js', 'atlas_full.css', 'atlas_full_core.js', 'atlas_full_admin.js', 'yinyang_operator.js', 'yinyang_operator.css', 'yinyang_maintenance.js'):
            abort(404)
        asset_response = send_file(str(ASSETS / name), conditional=True)
        # NEXUS VISUAL 95: prevent stale CSS/JS after deploying a visual release.
        asset_response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate'
        asset_response.headers['Pragma'] = 'no-cache'
        asset_response.headers['Expires'] = '0'
        return asset_response

    # ACTIONS-104 GOJO ROUTES: reuse NEXUS session; no second password.
    @app.route('/nexus-control/gojo', methods=['GET'])
    def nexus_gojo_room():
        if not signed_in():
            return redirect('/nexus-control/maintenance-login?next=gojo', code=302)
        resp = send_file(str(ASSETS / 'gojo_admin_room.html'), mimetype='text/html')
        resp.headers['Cache-Control'] = 'no-store'
        resp.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data: blob:; connect-src 'self'; worker-src blob:; font-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
        resp.headers['X-Frame-Options'] = 'SAMEORIGIN'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        return resp

    # ACTIONS-111: opt-in Python/SQLite editor beside the legacy Gojo room.
    from atlas_python_feature import register_atlas_python
    register_atlas_python(app, signed_in, require_csrf, CONFIG / 'network_atlas_python.sqlite3')

    @app.route('/nexus-control', methods=['GET'])
    def nexus_control_panel():
        resp = send_file(str(ASSETS / 'yinyang_operator.html'), mimetype='text/html')
        resp.headers['Cache-Control'] = 'no-store'
        resp.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
        resp.headers['X-Frame-Options'] = 'SAMEORIGIN'
        return resp

    @app.route('/nexus-control/maintenance', methods=['GET'])
    def nexus_maintenance():
        if not signed_in():return redirect('/nexus-control/maintenance-login',code=302)
        resp=send_file(str(PAGE_PATH),mimetype='text/html')
        resp.headers['Cache-Control']='no-store'
        resp.headers['Content-Security-Policy']="default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
        return resp

    @app.route('/nexus-control/maintenance-login',methods=['GET'])
    def nexus_maintenance_login():
        resp=app.response_class('<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Служебный вход</title><h1>Служебный вход в защищённые комнаты</h1><form id="legacy-login"><label>Логин <input name="username" autocomplete="username"></label><label>Пароль <input name="password" type="password" autocomplete="current-password" required></label><button>Войти</button></form><p id="legacy-result" role="status"></p><script src="/nexus-control/assets/yinyang_maintenance.js" defer></script></html>',mimetype='text/html')
        resp.headers['Cache-Control']='no-store';resp.headers['Content-Security-Policy']="default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'self'"
        return resp

    # YINYANG_OPERATOR_R1: no room login; other rooms and legacy credential/backup APIs unchanged.
    def operator_body():
        from urllib.parse import urlsplit
        # Cross-origin browser mutation protection, not authentication.
        origin=request.headers.get('Origin','')
        try:
            o=urlsplit(origin)
            proxy=request.remote_addr in ('127.0.0.1','::1')
            h=urlsplit('//'+(request.headers.get('X-Portsec-Host',request.host) if proxy else request.host))
            scheme=request.headers.get('X-Forwarded-Proto',request.scheme) if proxy else request.scheme
            if (o.scheme!=scheme or scheme not in ('http','https') or not o.hostname or o.hostname!=h.hostname or o.username or o.password or o.path or o.query or o.fragment or (o.port or (443 if scheme=='https' else 80))!=(h.port or (443 if scheme=='https' else 80))):abort(403)
        except ValueError:abort(403)
        if not request.is_json:abort(415)
        if request.content_length is not None and request.content_length>8192:abort(413)
        body=request.get_json(silent=True)
        if not isinstance(body,dict):abort(400)
        g.nexus_actor='local-operator'
        return body

    def operator_state():
        revision, root, layout, sites = _catalog_snapshot()
        raw=root['cisco_sites']
        for site in sites:
            by_host={str(d.get('host','')).strip():str(d.get('user','')) for d in raw.get(site['code'],[])}
            for d in site['devices']+[d for g in site['groups'] for d in g['devices']]:d['ssh_user']=by_host.get(d['host'],'')
        return {'revision':revision,'sites':sites,'ssh_profiles':{site:{v:yinyang_ssh.choices(raw,site,v) for v in sorted(VENDORS)} for site in set(raw)|set(layout['sites'])},'default_profiles':{v:yinyang_ssh.choices(raw,'',v) for v in sorted(VENDORS)}}

    def legacy_snapshot():
        return _legacy_snapshot()

    def legacy_layout_editable():
        import sqlite3
        path=LAYOUT_PATH.parent/'catalog.sqlite3'
        try:
            if path.is_symlink() or LAYOUT_PATH.is_symlink() or INVENTORY.is_symlink():return False
            catalog_service.parse_inventory(catalog_service.regular(INVENTORY))
            catalog_service.parse_layout(catalog_service.regular(LAYOUT_PATH))
            if not path.exists():
                # lstat distinguishes absence from permission errors; refuse stray journals.
                try:path.lstat();return False
                except FileNotFoundError:pass
                return not any(Path(str(path)+suffix).exists() for suffix in ('-wal','-shm','-journal'))
            c=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)
            try:
                c.execute('BEGIN')
                tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {'snapshot','pending','migration_baseline'}.issubset(tables):return False
                return all(c.execute('SELECT 1 FROM '+table+' LIMIT 1').fetchone() is None for table in ('snapshot','pending','migration_baseline'))
            finally:c.close()
        except Exception:return False

    def legacy_operator_state():
        raw,layout_raw,root,layout=legacy_snapshot()
        sites=_state_from_root(root,layout)
        return {'sites':sites,'revision':None,
                'ssh_profiles':{},'default_profiles':{},'legacy_mode':True,'layout_editable':legacy_layout_editable()}

    def legacy_commit_layout(before_raw,before_layout_raw,layout):
        if catalog_service.regular(INVENTORY)!=before_raw or catalog_service.regular(LAYOUT_PATH)!=before_layout_raw:
            raise ValueError('Каталог изменён другим процессом; повтори операцию')
        _backup_layout()
        data=(json.dumps(layout,indent=2,ensure_ascii=False,sort_keys=True)+'\n').encode('utf-8')
        catalog_service.replace_file(LAYOUT_PATH,data)

    def legacy_change_layout(action, body):
        with CONFIG_LOCK, _configuration_flock():
            if not legacy_layout_editable():raise ValueError('Изменения не сохранены: требуется восстановить каталог')
            if action not in ('site_rename','group_add','group_rename','group_move','group_delete'):
                raise ValueError('Для этой операции требуется рабочий каталог')
            before_raw,before_layout_raw,root,layout=legacy_snapshot()
            sites=layout['sites']
            inventory=root.get('cisco_sites',{})
            site=str(body.get('site','')).strip().upper()
            if site not in sites and site not in inventory:raise ValueError('Объект не найден')
            obj=sites.setdefault(site,{'label':_SITE_LABELS.get(site,site),'groups':[],'customized':False})
            groups=obj.setdefault('groups',[])
            if action.startswith('group_') and not obj.get('customized'):
                have={g['name'] for g in groups}
                for name in _initial_groups(site):
                    if name not in have:groups.append({'id':'auto-'+hashlib.sha256((site+name).encode()).hexdigest()[:12],'name':name,'hosts':[]})
                obj['customized']=True
            if action=='site_rename':obj['label']=_validate_str(body.get('name'),'Имя объекта')
            elif action=='group_add':
                name=_validate_str(body.get('name'),'Название группы')
                if any(g['name'].casefold()==name.casefold() for g in groups):raise ValueError('Группа уже существует')
                groups.append({'id':secrets.token_hex(6),'name':name,'hosts':[]})
            else:
                group=next((g for g in groups if g['id']==body.get('group')),None)
                if group is None:raise ValueError('Группа не найдена')
                if action=='group_rename':
                    name=_validate_str(body.get('name'),'Название группы')
                    if any(g is not group and g['name'].casefold()==name.casefold() for g in groups):raise ValueError('Группа уже существует')
                    group.setdefault('auto_name',_automatic_group_name(site,group));group['name']=name
                elif action=='group_delete':groups.remove(group)
                elif action=='group_move':
                    if body.get('direction') not in ('up','down'):raise ValueError('Неверное направление')
                    ix=groups.index(group);nxt=ix+(-1 if body.get('direction')=='up' else 1)
                    if 0<=nxt<len(groups):groups[ix],groups[nxt]=groups[nxt],groups[ix]
            legacy_commit_layout(before_raw,before_layout_raw,layout)
            _audit(action, site)
            return legacy_operator_state()

    @app.route('/api/nexus-control/operator/state',methods=['GET'])
    def nexus_operator_state():
        try:return response_json(operator_state())
        except Exception as exc:
            # Never include paths, raw data or credentials in logs or JSON.
            issue=catalog_error_code(exc)
            app.logger.warning('NEXUS catalog read failed: %s',issue)
            try:
                data=legacy_operator_state();data['catalog_issue']=issue
                return response_json(data)
            except Exception as fallback:
                app.logger.warning('NEXUS legacy read failed: %s',type(fallback).__name__)
                return response_json({'error':'Каталог и исходный Inventory недоступны; проверь журнал PORTSEC','catalog_issue':catalog_error_code(fallback)},503)

    @app.route('/api/nexus-control/operator/change',methods=['POST'])
    def nexus_operator_change():
        import yaml
        body=operator_body();action=body.get('action')
        if action not in ('site_add','site_rename','group_add','group_rename','group_delete','group_move','device_assign','device_remove','device_create','device_rename','device_edit'):
            return response_json({'error':'Недопустимое действие'},400)
        try:
            catalog_ready=True
            try:current_state=operator_state()
            except Exception:catalog_ready=False
            if not catalog_ready:
                if body.get('revision') is not None:raise CatalogConflict('Каталог недоступен. Закрой форму и повтори после обновления.')
                if action in ('site_rename','group_add','group_rename','group_delete','group_move'):
                    return response_json(legacy_change_layout(action, body))
                return response_json({'error':'Для этой операции требуется рабочий каталог'},503)
            if 'revision' in body and (type(body['revision']) is not int or body['revision']!=current_state['revision']):
                raise CatalogConflict('Каталог обновился. Закрой форму и повтори действие.')
            body['revision']=current_state['revision']
            info=None;enrollment=None
            if action=='device_create':
                site=str(body.get('site','')).strip().upper()
                raw=yaml.safe_load(INVENTORY.read_bytes())['cisco_sites']
                vendor=str(body.get('vendor','')).lower()
                if vendor not in VENDORS:raise ValueError('Выбери производителя')
                if 'user' in body or 'ssh_password' in body:raise ValueError('Учётные данные назначаются автоматически')
                use_unified=unified_auth.is_configured()
                if use_unified:
                    cred_pairs=[(u,p) for _,u,p in unified_auth.candidates_for_yinyang()]
                    user,manual_password=cred_pairs[0]
                else:
                    user,manual_password=device_profiles.universal()
                    cred_pairs=multi_auth.candidates()
                body['user']=user;record=_new_device_record(body)
                # Validate destination and duplicate before touching the network.
                sites=public_state();obj=next((x for x in sites if x['code']==site),None)
                gid=body.get('group','')
                if not isinstance(gid,str) or obj is None or (gid and not any(x['id']==gid for x in obj['groups'])):raise ValueError('Объект или группа не найдены')
                if any(d['host']==record['host'] or d['name'].casefold()==record['name'].casefold() for x in sites for d in x['devices']):raise ValueError('Имя или IP уже зарегистрированы')
                device_profiles.prepare()
                # PORTSEC_YINYANG_AUTOPIN_V1
                with device_profiles.enroll_pin(record["host"],vendor,user,BASE) as (pin,is_tofu):
                    try:
                        info,user,manual_password=yinyang_ssh.probe(app,BASE,record["host"],user,vendor,force_pin=pin,credential_pairs=cred_pairs)
                    except Exception:raise ValueError("SSH-проверка не выполнена; проверь доступность, доверенный ключ и учётные данные") from None
                    body["user"]=user;record=_new_device_record(body)
                    if not isinstance(info,dict) or info.get("vendor")!=vendor or type(info.get("port_count")) is not int or info["port_count"]<=0:raise ValueError("SSH-проверка не подтверждена")
                    shared_flag=False if use_unified else ((user,manual_password)==device_profiles.universal())
                    verified_pins=device_profiles._read(Path(pin))
                    profile_id=device_profiles.save_verified(record,manual_password,BASE,verified_pins=verified_pins,shared=shared_flag)
                    if is_tofu:device_profiles.commit_tofu_pin(record["host"],verified_pins,BASE)
                if use_unified:
                    matched_slot=unified_auth.find_slot(user,manual_password)
                    if matched_slot:unified_auth.remember_slot(record['host'],matched_slot)
                enrollment=(site,record,profile_id)
            if action=='device_edit':
                revision,root,old_layout,unused_sites=_catalog_snapshot()
                if revision!=body['revision']:raise CatalogConflict('Каталог обновился. Закрой форму и повтори действие.')
                site=str(body.get('site','')).strip().upper()
                if 'user' in body or 'ssh_password' in body:raise ValueError('Учётные данные назначаются автоматически')
                host=_validate_str(body.get('host'),'Текущий IP',45)
                _,old=_edit_target(root,site,host)
                body['user']=str(old['user'])
                ip_changed=str(body.get('new_host',''))!=host
                use_unified=unified_auth.is_configured()
                if ip_changed and device_profiles.FIELD not in old:
                    body['user']=unified_auth.candidates_for_yinyang()[0][1] if use_unified else device_profiles.universal()[0]
                host,old,record,changed=_edit_request(root,site,body)
                if changed:
                    device_profiles.prepare()
                    if use_unified:
                        preferred=None if device_profiles.FIELD not in old else (str(old['user']),device_profiles.load_record(old)[0])
                        pairs=[(u,p) for _,u,p in unified_auth.candidates_for_yinyang(host=old['host'],preferred_cred=preferred)]
                    else:
                        preferred=device_profiles.universal() if device_profiles.FIELD not in old else (str(old['user']),device_profiles.load_record(old)[0])
                        pairs=multi_auth.candidates(preferred)
                    try:
                        with device_profiles.edit_pin(old,record,BASE) as epin:
                            with device_profiles.enroll_pin(record["host"],record["vendor"],record["user"],BASE,existing_pin=epin) as (pin,is_tofu):
                                info,user,manual_password=yinyang_ssh.probe(app,BASE,record["host"],record["user"],record["vendor"],force_pin=pin,credential_pairs=pairs)
                                body["user"]=user
                                host,old,record,changed=_edit_request(root,site,body)
                                if not isinstance(info,dict) or info.get("vendor")!=record["vendor"] or type(info.get("port_count")) is not int or info["port_count"]<=0:raise ValueError("SSH-проверка не подтверждена")
                                shared_flag=False if use_unified else ((user,manual_password)==device_profiles.universal())
                                verified_pins=device_profiles._read(Path(pin))
                                profile_id=device_profiles.save_verified(record,manual_password,BASE,verified_pins=verified_pins,shared=shared_flag)
                                if is_tofu:device_profiles.commit_tofu_pin(record["host"],verified_pins,BASE)
                    except Exception:raise ValueError('SSH или сохранение профиля не подтверждено; Inventory не изменён') from None
                    if use_unified:
                        if ip_changed:unified_auth.forget_slot(host)
                        matched_slot=unified_auth.find_slot(user,manual_password)
                        if matched_slot:unified_auth.remember_slot(record['host'],matched_slot)
                    enrollment=(site,host,record,revision,profile_id)
            change_layout(action,body,enrollment=enrollment)
            data=operator_state()
            if info:
                data['verified_device']=info
                data['ssh_profile_saved']=True
            return response_json(data)
        except CatalogConflict as exc:return response_json({'error':str(exc)},409)
        except ValueError as exc:return response_json({'error':str(exc)},400)
        except Exception:
            # Do not expose raw Vault or SSH exceptions to the browser.
            return response_json({'error':'Операция не выполнена или не подтверждена; проверь Inventory'},503)

    @app.route('/api/nexus-control/login', methods=['POST'])
    def nexus_login():
        if not request.is_json:
            abort(415)
        if request.content_length is not None and request.content_length > 8192:
            abort(413)
        body = request.get_json(silent=True) or {}
        if not isinstance(body, dict):
            abort(400)
        password = body.get('password', '')
        username = body.get('username', '')
        # Original login remains password-only; secondary logins require both.
        if not isinstance(username, str) or len(username) > 64 or not isinstance(password, str) or len(password) > 200:
            return response_json({'error': 'Неверный логин или пароль'}, 401)
        username = username.strip().lower() or 'admin'
        source = str(request.remote_addr or 'unknown')[:72]
        with SESSION_LOCK:
            now = time.monotonic()
            attempts = [t for t in _login_attempts.get(source, []) if now - t < 300]
            _login_attempts[source] = attempts
            if len(attempts) >= 6:
                return response_json({'error': 'Слишком много попыток; повтори через 5 минут'}, 429)
            if not AUTH_PATH.is_file():
                return response_json({'error': 'Первый пароль ещё не задан на сервере'}, 503)
            try:
                if username == 'admin':
                    record = _read_json(AUTH_PATH, {})
                else:
                    record = _read_users()['users'].get(username)
                    if not record or record.get('enabled') is not True:
                        record = None
            except (OSError, ValueError):
                return response_json({'error': 'Настройки авторизации недоступны'}, 503)
            if not record or not verify_password(password, record):
                attempts.append(now)
                _audit('login_denied', username)
                return response_json({'error': 'Неверный логин или пароль'}, 401)
            _login_attempts.pop(source, None)
            token = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(32)
            _sessions[token] = {'expires': now + SESSION_SECONDS, 'csrf': csrf,
                                'username': username, 'epoch': record['epoch']}
            for key, session in list(_sessions.items()):
                if session['expires'] < now:
                    _sessions.pop(key, None)
        g.nexus_actor = username
        resp = response_json({'ok': True})
        resp.set_cookie('nexus_admin', token, max_age=SESSION_SECONDS,
                        secure=True, httponly=True, samesite='Strict', path='/')
        _audit('login_success', username)
        return resp

    @app.route('/api/nexus-control/state', methods=['GET'])
    def nexus_state():
        session = require()
        try:
            username = session.get('username', 'admin')
            return response_json({'sites': public_state(), 'csrf': session['csrf'],
                                  'identity': {'username': username,
                                               'is_primary': username == 'admin'}})
        except (ValueError, OSError, ImportError):
            return response_json({'error': 'Inventory недоступен'}, 503)

    @app.route('/api/nexus-control/change', methods=['POST'])
    def nexus_change():
        session = require_csrf()
        body = request.get_json(silent=True) or {}
        if not isinstance(body,dict):return response_json({'error':'Некорректный запрос'},400)
        try:
            if body.get('action') in ('device_create','device_edit'):raise ValueError('Добавление и редактирование SSH-профиля выполняются в комнате Инь-Ян')
            result = change_layout(body.get('action', ''), body)
            _audit('admin_change', session.get('username', 'admin') + ' ' + str(body.get('action', ''))[:40])
            return response_json({'sites': result})
        except ValueError as e:
            return response_json({'error': str(e)}, 400)
        except OSError:
            return response_json({'error': 'Не удалось сохранить конфигурацию'}, 503)

    @app.route('/api/nexus-control/users', methods=['GET', 'POST'])
    def nexus_users():
        if request.method == 'GET':
            require_primary()
            try:
                return response_json({'users': _safe_users()})
            except (ValueError, OSError):
                return response_json({'error': 'Реестр учётных записей недоступен'}, 503)
        require_csrf(primary=True)
        data = request.get_json(silent=True) or {}
        try:
            return response_json({'users': _edit_users(data.get('action'), data)})
        except (ValueError, TypeError) as e:
            return response_json({'error': str(e)}, 400)
        except OSError:
            return response_json({'error': 'Не удалось сохранить учётные записи'}, 503)

    @app.route('/api/nexus-control/change-password', methods=['POST'])
    def nexus_password_change():
        session = require_csrf()
        data = request.get_json(silent=True) or {}
        old, new, confirm = data.get('old', ''), data.get('new', ''), data.get('confirm', '')
        if new != confirm:
            return response_json({'error': 'Новые пароли не совпадают'}, 400)
        username = session.get('username', 'admin')
        with CONFIG_LOCK, _configuration_flock():
            if username == 'admin':
                record = _read_json(AUTH_PATH, {})
            else:
                users = _read_users()
                record = users['users'].get(username)
            if not record or not verify_password(old, record):
                return response_json({'error': 'Текущий пароль неверен'}, 403)
            try:
                new_record = password_hash(new)
                if verify_password(new, record):
                    raise ValueError('Новый пароль должен отличаться от текущего')
                if username == 'admin':
                    _atomic_json(AUTH_PATH, new_record)
                else:
                    record.update(new_record)
                    _atomic_json(USERS_PATH, users)
            except ValueError as e:
                return response_json({'error': str(e)}, 400)
            with SESSION_LOCK:
                for token, active in list(_sessions.items()):
                    if active.get('username', 'admin') == username:
                        _sessions.pop(token, None)
        _audit('password_changed', username)
        resp = response_json({'ok': True})
        resp.delete_cookie('nexus_admin', path='/')
        return resp

    @app.route('/api/nexus-control/logout', methods=['POST'])
    def nexus_logout():
        require_csrf()
        with SESSION_LOCK:
            _sessions.pop(request.cookies.get('nexus_admin', ''), None)
        resp = response_json({'ok': True})
        resp.delete_cookie('nexus_admin', path='/')
        return resp


if __name__=='__main__':
    if len(sys.argv)!=2 or sys.argv[1]!='setup-password':
        print('Использование: python3 nexus_control_feature.py setup-password',file=sys.stderr)
        sys.exit(2)
    try:setup_password()
    except (ValueError,OSError) as e:
        print('Ошибка:',e,file=sys.stderr)
        sys.exit(1)
