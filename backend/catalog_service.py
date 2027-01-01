"""SQLite catalog with a durable two-file publication journal (Python 3.8+).
Caller serializes all writers with the existing NEXUS configuration flock.
Inventory bytes are preserved, including comments and unrelated YAML keys.
"""
import contextlib
import copy
import json
import os
import sqlite3
import stat
import tempfile
import uuid
from pathlib import Path
import yaml

NAMESPACE = uuid.UUID('c2f365dd-d748-4882-9324-e6c520256c9f')

def stable_id(*parts):
    return str(uuid.uuid5(NAMESPACE, json.dumps(parts, ensure_ascii=False)))

def parse_inventory(raw):
    if raw is None:raise ValueError('Inventory отсутствует')
    tree=yaml.compose(raw,Loader=yaml.SafeLoader)
    seen=set()
    def check(node):
        if id(node) in seen:return
        seen.add(id(node))
        if isinstance(node,yaml.nodes.MappingNode):
            keys=set()
            for k,v in node.value:
                if isinstance(k,yaml.nodes.ScalarNode):
                    key=(k.tag,k.value)
                    if key in keys:raise ValueError('Повторяющийся ключ Inventory')
                    keys.add(key)
                check(v)
        elif isinstance(node,yaml.nodes.SequenceNode):
            for child in node.value:check(child)
    check(tree)
    root = yaml.safe_load(raw)
    if not isinstance(root, dict) or not isinstance(root.get('cisco_sites'), dict):
        raise ValueError('Некорректный Inventory')
    sites = root['cisco_sites']
    if any(not isinstance(k, str) or k != k.strip().upper() or not isinstance(v, list) or any(not isinstance(d, dict) for d in v) for k,v in sites.items()):
        raise ValueError('Неподдерживаемая структура Inventory; миграция остановлена')
    return root

def parse_layout(raw):
    def unique(pairs):
        data={}
        for k,v in pairs:
            if k in data:raise ValueError('Повторяющийся ключ layout')
            data[k]=v
        return data
    value = json.loads(raw,object_pairs_hook=unique) if raw is not None else {'version':1,'sites':{}}
    if not isinstance(value, dict) or not isinstance(value.get('sites'), dict):
        raise ValueError('Некорректный каталог объектов')
    for site,saved in value['sites'].items():
        if not isinstance(saved,dict) or not isinstance(saved.get('groups',[]),list) or not isinstance(saved.get('label',site),str):raise ValueError('Некорректный объект layout')
        ids=set()
        for group in saved.get('groups',[]):
            if not isinstance(group,dict) or not isinstance(group.get('id'),str) or not group['id'] or not isinstance(group.get('name'),str) or not isinstance(group.get('hosts',[]),list) or any(not isinstance(h,str) for h in group.get('hosts',[])):raise ValueError('Некорректная группа layout')
            if group['id'] in ids:raise ValueError('Повторяющийся идентификатор группы')
            ids.add(group['id'])
        if not isinstance(saved.get('unassigned_hosts',[]),list) or any(not isinstance(h,str) for h in saved.get('unassigned_hosts',[])):raise ValueError('Некорректная привязка layout')
    return value

def yaml_site_key(site):
    return site if yaml.safe_load(site)==site else json.dumps(site,ensure_ascii=False)

def empty_sites(raw, layout):
    """Append empty sites without rewriting unrelated YAML bytes."""
    root = parse_inventory(raw)
    missing = sorted(set(layout['sites']) - set(root['cisco_sites']))
    if not missing: return raw
    import re
    if any(not re.fullmatch(r'[A-Z0-9_]{2,12}', s) for s in missing):
        raise ValueError('Неподдерживаемый код объекта')
    text=raw.decode('utf-8'); tree=yaml.compose(text)
    nodes=[v for k,v in tree.value if k.value=='cisco_sites']
    if len(nodes)!=1 or not isinstance(nodes[0],yaml.nodes.MappingNode): raise ValueError('Неоднозначный Inventory')
    node=nodes[0]
    if node.flow_style:
        if node.value: raise ValueError('Нужен блочный cisco_sites')
        start,end=node.start_mark.index,node.end_mark.index
        indent=next(k.start_mark.column for k,v in tree.value if k.value=='cisco_sites')+2
        suffix=text[end:]; eol=suffix.find('\n'); eol=len(suffix) if eol<0 else eol
        result=text[:start].rstrip(' ')+suffix[:eol]+'\n'+''.join(' '*indent+yaml_site_key(s)+': []\n' for s in missing)+suffix[eol+1:]
    else:
        indent=node.value[0][0].start_mark.column;end=node.end_mark.index
        line=text.rfind('\n',0,end)+1; offset=line if not text[line:end].strip() else end
        prefix=text[:offset];prefix+= '\n' if prefix and not prefix.endswith('\n') else ''
        result=prefix+''.join(' '*indent+yaml_site_key(s)+': []\n' for s in missing)+text[offset:]
    expected=copy.deepcopy(root);expected['cisco_sites'].update({s:[] for s in missing})
    if yaml.safe_load(result)!=expected: raise ValueError('Проверка экспорта Inventory не пройдена')
    return result.encode('utf-8')

def regular(path):
    if path.is_symlink(): raise ValueError('Символьная ссылка каталога запрещена')
    if not path.exists(): return None
    if not stat.S_ISREG(path.stat().st_mode): raise ValueError('Неверный тип файла каталога')
    return path.read_bytes()

def replace_file(path, data):
    """Atomic projection/restore; preserve existing owner and mode."""
    if path.is_symlink(): raise ValueError('Символьная ссылка каталога запрещена')
    if data is None:
        if path.exists(): path.unlink()
    else:
        path.parent.mkdir(parents=True,exist_ok=True)
        old=path.stat() if path.exists() else None
        fd,tmp=tempfile.mkstemp(prefix='.catalog-',dir=str(path.parent))
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(data); f.flush()
                if old:
                    if (os.fstat(f.fileno()).st_uid,os.fstat(f.fileno()).st_gid)!=(old.st_uid,old.st_gid): os.fchown(f.fileno(),old.st_uid,old.st_gid)
                    os.fchmod(f.fileno(),stat.S_IMODE(old.st_mode))
                os.fsync(f.fileno())
            os.replace(tmp,path)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
    if path.parent.exists():
        fd=os.open(str(path.parent),os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)

class Catalog:
    def __init__(self, inventory, layout, make_state):
        self.inventory=Path(inventory);self.layout=Path(layout);self.path=self.layout.parent/'catalog.sqlite3';self.make_state=make_state
    @contextlib.contextmanager
    def db(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        fd=os.open(str(self.path),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode): raise ValueError('Некорректный SQLite')
            os.fchmod(fd,0o600)
        finally: os.close(fd)
        c=sqlite3.connect(str(self.path),timeout=10)
        try:
            c.execute('PRAGMA foreign_keys=ON');c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA synchronous=FULL')
            c.executescript('''
            CREATE TABLE IF NOT EXISTS snapshot(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, inventory BLOB NOT NULL, layout BLOB);
            CREATE TABLE IF NOT EXISTS migration_baseline(id INTEGER PRIMARY KEY CHECK(id=1), inventory BLOB NOT NULL, layout BLOB);
            CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY CHECK(id=1), inventory BLOB NOT NULL, layout BLOB);
            CREATE TABLE IF NOT EXISTS sites(id TEXT PRIMARY KEY, code TEXT UNIQUE NOT NULL, label TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS groups(id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, legacy_id TEXT NOT NULL, label TEXT NOT NULL, position INTEGER NOT NULL, UNIQUE(site_id,legacy_id));
            CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, host TEXT NOT NULL, name TEXT NOT NULL, vendor TEXT NOT NULL, UNIQUE(site_id,host));
            CREATE TABLE IF NOT EXISTS membership(group_id TEXT REFERENCES groups(id) ON DELETE CASCADE, device_id TEXT REFERENCES devices(id) ON DELETE CASCADE, PRIMARY KEY(group_id,device_id));
            ''')
            yield c
        finally: c.close()
    def index(self,c,raw,layout):
        state=self.make_state(parse_inventory(raw),parse_layout(layout))
        c.execute('DELETE FROM sites')
        for site in state:
            code=site['code']; sid=stable_id('site',code)
            c.execute('INSERT INTO sites VALUES(?,?,?)',(sid,code,site['label']))
            for d in site['devices']:
                did=stable_id('device',code,d['host'])
                c.execute('INSERT INTO devices VALUES(?,?,?,?,?)',(did,sid,d['host'],d['name'],d['vendor']))
            for i,g in enumerate(site['groups']):
                gid=stable_id('group',code,g['id'])
                c.execute('INSERT INTO groups VALUES(?,?,?,?,?)',(gid,sid,g['id'],g['name'],i))
                for d in g['devices']:
                    c.execute('INSERT OR IGNORE INTO membership VALUES(?,?)',(gid,stable_id('device',code,d['host'])))
    def snapshot(self,c): return c.execute('SELECT revision,inventory,layout FROM snapshot WHERE id=1').fetchone()
    def live(self): return regular(self.inventory),regular(self.layout)
    def publish(self,old,new):
        for path,a,b in zip((self.inventory,self.layout),old,new):
            value=regular(path)
            if value!=a and value!=b: raise ValueError('Внешнее изменение '+path.name+'; публикация остановлена')
        for path,a,b in zip((self.inventory,self.layout),old,new):
            if regular(path)!=b: replace_file(path,b)
    def finish(self,c,row,target):
        with c:
            self.index(c,*target)
            c.execute('UPDATE snapshot SET revision=?,inventory=?,layout=? WHERE id=1',(row[0]+1,*target))
            c.execute('DELETE FROM pending')
    def recover(self,c,row):
        pending=c.execute('SELECT inventory,layout FROM pending WHERE id=1').fetchone()
        if pending is not None:
            c.execute('BEGIN')
            try:self.index(c,*pending)
            finally:c.rollback()
            self.publish(row[1:],pending);self.finish(c,row,pending);row=self.snapshot(c)
        return row
    def ensure(self,c):
        row=self.snapshot(c)
        initial = row is None
        if row is None:
            raw,layout=self.live();parse_inventory(raw);parse_layout(layout)
            with c:
                self.index(c,raw,layout)
                c.execute('INSERT INTO migration_baseline VALUES(1,?,?)',(raw,layout))
                c.execute('INSERT INTO snapshot VALUES(1,1,?,?)',(raw,layout))
            row=self.snapshot(c)
        row=self.recover(c,row)
        live=self.live()
        if live!=row[1:]:
            # External Inventory is authoritative. Never publish over it during import.
            # Layout edits are not silently merged; pending publication was recovered above.
            if live[1]!=row[2]:raise ValueError('Внешнее изменение групп: требуется сверка каталога')
            parse_inventory(live[0]);parse_layout(live[1])
            with c:
                c.execute('BEGIN IMMEDIATE')
                if self.snapshot(c)!=row or c.execute('SELECT 1 FROM pending').fetchone() or self.live()!=live:
                    raise ValueError('Каталог изменился во время синхронизации')
                self.index(c,*live)
                if self.live()!=live:raise ValueError('Inventory изменился во время синхронизации')
                c.execute('UPDATE snapshot SET revision=?,inventory=?,layout=? WHERE id=1',(row[0]+1,*live))
            row=self.snapshot(c)
        # Export legacy virtual sites only on first migration. Later reads never recreate
        # a site deliberately removed from the external inventory.
        if initial:
            exported=empty_sites(row[1],parse_layout(row[2]))
            if exported!=row[1]: self.commit_db(c,row,(exported,row[2]));row=self.snapshot(c)
        return row
    def read(self):
        with self.db() as c:return self.ensure(c)
    def commit_db(self,c,row,target,writer=None):
        if self.live()!=row[1:]:raise ValueError('Каталог изменился, повтори операцию')
        if row[1:]==target:return
        # Validate all index constraints before any filesystem mutation.
        c.execute('BEGIN')
        try:self.index(c,*target)
        finally:c.rollback()
        with c:c.execute('INSERT INTO pending VALUES(1,?,?)',target)
        try:
            if writer:writer(row[1:],target)
            else:self.publish(row[1:],target)
            if self.live()!=target:raise ValueError('Не совпадает экспорт каталога')
            self.finish(c,row,target)
        except BaseException:
            # Recover the old projections if they only contain our own writes.
            # If recovery is impossible, leave durable pending for next startup.
            self.publish(target,row[1:])
            with c:c.execute('DELETE FROM pending')
            raise
    def commit(self,before,updated,layout,writer=None,expected=None):
        with self.db() as c:
            row=self.ensure(c)
            if row[1]!=before or (expected is not None and row!=expected):raise ValueError('Каталог изменился, повтори операцию')
            new_sites = set(layout['sites']) - set(parse_layout(row[2])['sites'])
            raw=empty_sites(updated,{'sites':{k:layout['sites'][k] for k in new_sites}})
            layout_raw=(json.dumps(layout,indent=2,ensure_ascii=False,sort_keys=True)+'\n').encode('utf-8')
            self.commit_db(c,row,(raw,layout_raw),writer)
            return self.snapshot(c)[0]

def labels(config,defaults):
    """Public labels only; never export SSH fields or raw snapshots."""
    p=Path(config)/'catalog.sqlite3'
    result=dict(defaults)
    if not p.is_file():return result
    c=sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True,timeout=3)
    try:result.update(dict(c.execute('SELECT code,label FROM sites')))
    finally:c.close()
    return result

def public_view(config, site):
    p=Path(config)/'catalog.sqlite3'
    if not p.is_file():return None
    c=sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True,timeout=3)
    try:
        c.execute('BEGIN')
        if c.execute('SELECT 1 FROM pending').fetchone():raise ValueError('Каталог обновляется')
        rev=c.execute('SELECT revision FROM snapshot WHERE id=1').fetchone()
        if rev is None:return None
        labels=dict(c.execute('SELECT code,label FROM sites'))
        groups=[]
        for gid,name in c.execute('SELECT g.id,g.label FROM groups g JOIN sites s ON g.site_id=s.id WHERE s.code=? ORDER BY g.position',(site,)):
            hosts=[r[0] for r in c.execute('SELECT d.host FROM membership m JOIN devices d ON m.device_id=d.id WHERE m.group_id=? ORDER BY d.host',(gid,))]
            groups.append({'id':gid,'name':name,'hosts':hosts})
        return {'revision':rev[0],'labels':labels,'groups':groups}
    finally:c.close()
