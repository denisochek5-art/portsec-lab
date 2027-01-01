"""Unified two-list SSH auth store (List 1 -> List 2) with per-host slot cache."""
import contextlib
import fcntl
import ipaddress
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path
import portsec_device_profiles as profiles

AAD = b'PORTSEC_UNIFIED_AUTH_V1'
ENC_NAME = 'unified_auth_v1.enc'
SLOTS_NAME = 'unified_auth_slots.json'
LOCK_NAME = '.unified-auth.lock'
MAX_PER_LIST = 5


def enc_path():
    return profiles.BASE / ENC_NAME


def slots_path():
    return profiles.BASE / SLOTS_NAME


def is_configured():
    p = enc_path()
    return os.path.lexists(str(p)) and not p.is_symlink()


def _validate_list(rows, prefix):
    if not isinstance(rows, list) or len(rows) > MAX_PER_LIST:
        raise ValueError('В списке допустимо от 0 до %d пар' % MAX_PER_LIST)
    out = []
    for idx, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise ValueError('Некорректная запись пары')
        u = profiles._universal_user(str(row.get('user', '')).strip())
        p = profiles._password(str(row.get('password', '')))
        out.append({'id': '%s:%d' % (prefix, idx), 'user': u, 'password': p})
    return out


def save_lists(list1, list2):
    l1 = _validate_list(list1, 'list1')
    l2 = _validate_list(list2, 'list2')
    if not l1 and not l2:
        raise ValueError('Нужна хотя бы одна пара логин/пароль')
    cipher = profiles._cipher(True)
    profiles._directory(profiles.BASE)
    p = enc_path()
    with os.fdopen(profiles._open(profiles.BASE / LOCK_NAME, os.O_RDWR | os.O_CREAT), 'r+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        prev = profiles._read(p) if os.path.lexists(str(p)) else None
        payload = json.dumps({'version': 1, 'list1': l1, 'list2': l2}, ensure_ascii=False).encode('utf-8')
        nonce = secrets.token_bytes(12)
        encrypted = nonce + cipher.encrypt(nonce, payload, AAD)
        if cipher.decrypt(encrypted[:12], encrypted[12:], AAD) != payload:
            raise ValueError('Проверка шифрования не пройдена')
        fd, tmp = tempfile.mkstemp(prefix='.ua-enc-', dir=str(profiles.BASE))
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(encrypted)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            if prev is not None:
                profiles._new(profiles.BASE / ('unified-auth-backup-' + secrets.token_hex(8) + '.enc'), prev)
            os.replace(tmp, str(p))
            profiles._fsync_dir(profiles.BASE)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
    return len(l1), len(l2)


def load_lists():
    raw = profiles._read(enc_path())
    data = json.loads(profiles._cipher(False).decrypt(raw[:12], raw[12:], AAD))
    if data.get('version') != 1:
        raise ValueError('Неподдерживаемая версия хранилища')
    l1 = [(r['id'], profiles._universal_user(r['user']), profiles._password(r['password'])) for r in data.get('list1', [])]
    l2 = [(r['id'], profiles._universal_user(r['user']), profiles._password(r['password'])) for r in data.get('list2', [])]
    if not l1 and not l2:
        raise ValueError('Списки авторизации пусты')
    return l1, l2


def _read_slots():
    p = slots_path()
    if not os.path.lexists(str(p)):
        return {}
    try:
        data = json.loads(profiles._read(p).decode('utf-8'))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_slots(mapping):
    profiles._directory(profiles.BASE)
    p = slots_path()
    payload = (json.dumps(mapping, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode('utf-8')
    fd, tmp = tempfile.mkstemp(prefix='.ua-slots-', dir=str(profiles.BASE))
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, str(p))
        profiles._fsync_dir(profiles.BASE)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def _norm_host(host):
    h = str(host or '').strip()
    try:
        return h if str(ipaddress.IPv4Address(h)) == h else ''
    except Exception:
        return ''


def get_slot(host):
    h = _norm_host(host)
    if not h:
        return None
    val = _read_slots().get(h)
    return val if isinstance(val, str) and val else None


def remember_slot(host, slot_id):
    h = _norm_host(host)
    if not h or not slot_id:
        return
    try:
        profiles._directory(profiles.BASE)
        with os.fdopen(profiles._open(profiles.BASE / LOCK_NAME, os.O_RDWR | os.O_CREAT), 'r+b') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            slots = _read_slots()
            if slots.get(h) == slot_id:
                return
            slots[h] = str(slot_id)
            _write_slots(slots)
    except Exception:
        pass


def forget_slot(host):
    h = _norm_host(host)
    if not h:
        return
    try:
        profiles._directory(profiles.BASE)
        with os.fdopen(profiles._open(profiles.BASE / LOCK_NAME, os.O_RDWR | os.O_CREAT), 'r+b') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            slots = _read_slots()
            if h in slots:
                slots.pop(h, None)
                _write_slots(slots)
    except Exception:
        pass


def clear_slots():
    profiles._directory(profiles.BASE)
    with os.fdopen(profiles._open(profiles.BASE / LOCK_NAME, os.O_RDWR | os.O_CREAT), 'r+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _write_slots({})


def _dedup(entries):
    out = []
    seen = set()
    for sid, u, p in entries:
        key = (u, p)
        if key not in seen:
            seen.add(key)
            out.append((sid, u, p))
    return out


def candidates_for_device(device, specific_cred=None):
    l1, l2 = load_lists()
    all_entries = l1 + l2
    by_id = {sid: (sid, u, p) for sid, u, p in all_entries}
    rem = get_slot(device.get('host'))
    ordered = []
    if rem and rem in by_id:
        ordered.append(by_id[rem])
        if specific_cred is not None:
            ordered.append((None, specific_cred[0], specific_cred[1]))
    elif specific_cred is not None:
        ordered.append((None, specific_cred[0], specific_cred[1]))
    ordered.extend(all_entries)
    return _dedup(ordered)


def candidates_for_yinyang(host=None, preferred_cred=None):
    l1, l2 = load_lists()
    all_entries = l1 + l2
    by_id = {sid: (sid, u, p) for sid, u, p in all_entries}
    rem = get_slot(host) if host else None
    ordered = []
    if rem and rem in by_id:
        ordered.append(by_id[rem])
    if preferred_cred is not None:
        ordered.append((None, preferred_cred[0], preferred_cred[1]))
    ordered.extend(all_entries)
    return _dedup(ordered)


def find_slot(user, password):
    if not is_configured():
        return None
    l1, l2 = load_lists()
    for sid, u, p in l1 + l2:
        if u == user and p == password:
            return sid
    return None


def redact_all(value, secrets_list):
    res = value
    for s in secrets_list or ():
        if isinstance(s, str) and s:
            res = profiles.redact(res, s)
    return res


def _parse_kv_stdin(text):
    kv = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if '=' not in line:
            raise ValueError('Неверная строка (ожидается КЛЮЧ=ЗНАЧЕНИЕ): ' + line[:40])
        k, v = line.split('=', 1)
        kv[k.strip()] = v
    l1, l2 = [], []
    for idx in range(1, MAX_PER_LIST + 1):
        u = kv.get('LIST1_USER_%d' % idx, '').strip()
        p = kv.get('LIST1_PASS_%d' % idx, '')
        if u or p:
            if not u or not p:
                raise ValueError('Неполная пара LIST1 #%d' % idx)
            l1.append({'user': u, 'password': p})
    for idx in range(1, MAX_PER_LIST + 1):
        u = kv.get('LIST2_USER_%d' % idx, '').strip()
        p = kv.get('LIST2_PASS_%d' % idx, '')
        if u or p:
            if not u or not p:
                raise ValueError('Неполная пара LIST2 #%d' % idx)
            l2.append({'user': u, 'password': p})
    return l1, l2


def main():
    args = sys.argv[1:]
    try:
        if args == ['--status']:
            if not is_configured():
                print('UNIFIED_AUTH_CONFIGURED=False')
                return
            l1, l2 = load_lists()
            slots = _read_slots()
            print('UNIFIED_AUTH_CONFIGURED=True')
            print('LIST1:', ', '.join('%s(%s)' % (sid, u) for sid, u, _ in l1))
            print('LIST2:', ', '.join('%s(%s)' % (sid, u) for sid, u, _ in l2))
            print('REMEMBERED_HOSTS=%d' % len(slots))
            return
        if args == ['--reset-slots']:
            clear_slots()
            print('SLOTS_CLEARED=True')
            return
        if args == ['--set-kv']:
            l1, l2 = _parse_kv_stdin(sys.stdin.read())
            c1, c2 = save_lists(l1, l2)
            print('UNIFIED_AUTH_SAVED list1=%d list2=%d' % (c1, c2))
            return
        raise ValueError('Использование: --status | --set-kv | --reset-slots')
    except Exception as exc:
        print('UNIFIED_AUTH_ERROR:', exc, file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
