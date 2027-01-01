#!/usr/bin/env python3
"""ACTIONS-127: bidirectional read-only LLDP graph; preserve unmatched observations.

A path consists only of reciprocal LLDP port pairs between authenticated devices.
Unknown LLDP switch candidates may be queried without a CIDR allowlist. CLI remains read-only.
"""
import portsec_device_profiles as device_profiles
import ipaddress
import json
import re
import subprocess
import threading
import tempfile
import os
from contextlib import contextmanager
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


_LOCK = threading.RLock()
_BUSY = set()
_CACHE = {}
_TTL = 30
_MAX_ACCESS_QUERIES = 64
_MAX_WORKERS = 4
_ACCESS_TIMEOUT = 45
_MAX_LEVELS = 12
_MAX_SCAN_SECONDS = 110  # after successful core login; bounds time spent scanning access devices
_ALLOWED_CORE = {'nxos', 'cisco_ios_core'}
_ALLOWED_SWITCH = {'cisco', 'huawei', 'extreme'}


def _dns_identity(value):
    """Case-insensitive exact DNS/LLDP identity; no live DNS or fuzzy matching."""
    if not isinstance(value, str):
        return ''
    text = value.strip().strip('\"\'').strip().rstrip('.').casefold()
    # LLDP chassis IDs can be MAC addresses / opaque labels: don't treat those
    # as inventory hostnames. ASCII DNS / Cisco-style device IDs only.
    if len(text) > 253 or not re.fullmatch(r'[a-z0-9_-]+(?:\.[a-z0-9_-]+)*', text):
        return ''
    return text


def _name(value):
    """Conservative short hostname; used only after full-name checks."""
    identity = _dns_identity(value)
    return identity.split('.')[0] if identity else ''


def _ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return ''


def _device_identities(device):
    """Only inventory-defined names, optional explicit aliases and addresses."""
    names = []
    for key in ('name', 'hostname', 'fqdn', 'dns_name', 'device_name'):
        value = device.get(key)
        if isinstance(value, str):
            names.append(value)
    for key in ('alias', 'aliases'):
        value = device.get(key)
        if isinstance(value, str):
            names.append(value)
        elif isinstance(value, (list, tuple)):
            names.extend(x for x in value if isinstance(x, str))
    # 'host' can be either an IP or the inventory hostname/FQDN.
    names.append(device.get('host', ''))
    names = {_dns_identity(x) for x in names}
    names.discard('')
    ips = {_ip(device.get(k, '')) for k in ('host', 'management_ip', 'mgmt_ip', 'ansible_host', 'ip')}
    ips.discard('')
    return names, ips


def _name_matches(identity, known):
    """Indices of inventory identities supported by this LLDP name.

    An exact FQDN is stronger than a shared short label. Short labels MUST
    remain unique even when one device literally has 'sw1' as its name and
    another has 'sw1.somewhere'.
    """
    if not identity:
        return []
    exact = [i for i, (device, names, ips) in enumerate(known) if identity in names]
    if '.' in identity:
        if exact:
            return exact
        short = identity.split('.')[0]
        return [i for i, (device, names, ips) in enumerate(known)
                if any(n.split('.')[0] == short for n in names)
                # A different explicitly configured domain is a contradiction.
                and not any('.' in n and not _ip(n) and n != identity for n in names)]
    # A short name must be unique across ALL inventory identities and aliases.
    return [i for i, (device, names, ips) in enumerate(known)
            if any(n.split('.')[0] == identity for n in names)]


def _match(neighbor, entries):
    """Unique exact IP, FQDN or hostname; reject ambiguous/conflicting evidence.

    No DNS lookups or guessing across sites. The caller provides only the
    selected site's inventory (and optionally the core). A real LLDP
    management IP that doesn't match inventory blocks a name-only match.
    """
    raw_management_ip = neighbor.get('management_ip', '')
    management_ip = _ip(raw_management_ip)
    identity = _dns_identity(neighbor.get('name') or neighbor.get('inventory_name') or '')
    name_as_ip = _ip(identity)
    if name_as_ip:
        if management_ip and name_as_ip != management_ip:
            return None
        management_ip, identity = name_as_ip, ''
    known = [(device, *_device_identities(device)) for device in entries]
    identities = _name_matches(identity, known)

    if management_ip:
        candidates = [i for i, (device, names, ips) in enumerate(known) if management_ip in ips]
        if len(candidates) != 1:
            return None
        if identities and candidates[0] not in identities:
            return None
        return known[candidates[0]][0]
    if raw_management_ip:
        # An invalid explicit address should not silently fall back to name.
        return None
    return known[identities[0]][0] if len(identities) == 1 else None


_PROBE_ERRORS = {
    'RBAC': 'Недостаточно прав роли для просмотра LLDP',
    'SSH_AUTH': 'Ошибка SSH-аутентификации',
    'SSH_UNAVAILABLE': 'SSH недоступен',
    'VENDOR_UNCONFIRMED': 'Тип нового коммутатора не подтверждён',
    'LLDP_UNAVAILABLE': 'Команда LLDP не поддерживается или отключена',
    'PAGING': 'Не удалось отключить постраничный вывод',
    'TIMEOUT': 'Тайм-аут SSH/LLDP',
    'NO_DATA': 'Не удалось получить данные LLDP',
    'PARSE_FORMAT': 'Формат вывода LLDP не распознан',
}


def _probe(cli, device, password, timeout, core=False, pin=None):
    """Returns (JSON, safe error) without leaking credentials or raw CLI output."""
    if not password:
        return None, 'Нет SSH-пароля для опроса'
    if core:
        args = ['python3', str(cli), '--host', str(device['host']), '--user', str(device['user']),
                '--vendor', str(device['vendor'])]
    else:
        args = [str(cli), '--name', str(device['name']), '--host', str(device['host']),
                '--user', str(device['user']), '--vendor', str(device['vendor']), '--output', '-']
    if device.get('_new'):args.append('--verify-switch')
    args.extend(['--route-mode','--budget',str(max(1,int(timeout)-2))])
    try:
        proc = subprocess.run(args, input=password+'\n', text=True, env=device_profiles.env(device,pin),
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=timeout, check=False)
        if len(proc.stdout) > 3_000_000:
            return None, _PROBE_ERRORS['NO_DATA']
        lines = proc.stdout.strip().splitlines()
        data = json.loads(lines[-1]) if lines else None
        if not isinstance(data, dict):
            return None, _PROBE_ERRORS['NO_DATA']
        if data.get('ok') is True and proc.returncode == 0:
            return device_profiles.redact(data,password), ''
        code = str(data.get('error_code') or 'NO_DATA')
        return None, _PROBE_ERRORS.get(code, _PROBE_ERRORS['NO_DATA'])
    except subprocess.TimeoutExpired:
        return None, _PROBE_ERRORS['TIMEOUT']
    except (OSError, ValueError, IndexError):
        return None, _PROBE_ERRORS['SSH_UNAVAILABLE']


def _command(cli, device, password, timeout, core=False):
    """Compatibility wrapper retained for safe tests and legacy callers."""
    return _probe(cli, device, password, timeout, core)[0]


class CorePinError(RuntimeError):
    pass


class CorePinMissing(CorePinError):
    pass


class TofuPinError(CorePinError):
    pass


@contextmanager
def _core_pin(host):
    # Same path as the successfully used CORE sample collector: read existing
    # trusted records, pass a short-lived 0600 file to the strict SSH transport.
    # No keyscan, no TOFU, no fallback to unchecked SSH, no persistent pin cache.
    try:
        if str(ipaddress.IPv4Address(host)) != host:
            raise ValueError('invalid host')
        pins = device_profiles._pins(host, device_profiles.ROOT)
    except device_profiles.MissingTrustedPin:
        raise CorePinMissing('SSH-ключ ядра отсутствует в доверенных хранилищах') from None
    except Exception:
        raise CorePinError('Не удалось прочитать доверенные SSH-ключи ядра') from None
    if not isinstance(pins, bytes) or not 1 <= len(pins) <= 131072:
        raise CorePinError('Недопустимое содержимое доверенного SSH-ключа ядра')
    try:
        directory = tempfile.TemporaryDirectory(prefix='portsec-lldp-core-')
    except OSError:
        raise CorePinError('Не удалось создать временную папку SSH-ключа ядра') from None
    with directory as folder:
        pin = Path(folder) / 'core.pin'
        try:
            fd = os.open(str(pin), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(pins)
            # Reuse R5 owner/mode/link-count checks, not just file existence.
            if device_profiles._read(pin) != pins:
                raise ValueError('pin mismatch')
        except Exception:
            raise CorePinError('Не удалось подготовить временный SSH-ключ ядра') from None
        yield str(pin)


# R5: TOFU is restricted to unknown LLDP switch candidates admitted by resolve().
# It NEVER modifies the R5 trusted stores or authenticates with unchecked SSH.
_TOFU_DIR='lldp-tofu-pins-v1'
_TOFU_TYPES={'ssh-rsa','ssh-ed25519','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521'}


def _tofu_records(host,raw):
    import base64
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key
    if not isinstance(raw,bytes) or not 1<=len(raw)<=65536:raise TofuPinError('Некорректный SSH-ключ TOFU')
    keys={}
    try:
        for line in raw.decode('ascii').splitlines():
            if not line or line.startswith('#'):continue
            fields=line.split()
            if len(fields)!=3 or fields[0]!=host or fields[1] not in _TOFU_TYPES:raise ValueError('record')
            typ,key=fields[1:];decoded=base64.b64decode(key,validate=True)
            if not decoded or len(decoded)>16384:raise ValueError('size')
            load_ssh_public_key((typ+' '+key).encode('ascii'))
            if typ in keys and keys[typ]!=key:raise ValueError('conflict')
            keys[typ]=key
        if not keys:raise ValueError('empty')
    except Exception:raise TofuPinError('Некорректный или противоречивый SSH-ключ TOFU') from None
    return ''.join(host+' '+t+' '+k+'\n' for t,k in sorted(keys.items())).encode('ascii')


def _tofu_scan(host,timeout):
    # ssh-keyscan does not authenticate or receive credentials. The subsequent
    # R5 SSH session proves possession of a pinned private key before password.
    if str(ipaddress.IPv4Address(host))!=host:raise TofuPinError('Некорректный адрес TOFU')
    if timeout<2:raise TofuPinError('Исчерпан бюджет поиска TOFU')
    try:
        p=subprocess.run(['/usr/bin/ssh-keyscan','-4','-T',str(min(4,max(1,int(timeout)-1))),'-t','rsa,ecdsa,ed25519',host],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=min(7,timeout),check=False)
    except (OSError,subprocess.TimeoutExpired):raise TofuPinError('Не удалось получить публичный SSH-ключ нового коммутатора') from None
    if p.returncode!=0:raise TofuPinError('Новый коммутатор не предоставил SSH-ключ')
    return _tofu_records(host,p.stdout)


@contextmanager
def _unknown_pin(host,site,timeout):
    from contextlib import ExitStack
    if not re.fullmatch(r'[A-Z0-9_-]{2,12}',site) or not _valid_management_ipv4(host):raise TofuPinError('Некорректный management-IP нового коммутатора')
    # The existing cross-worker discovery flock serializes enrollment. O_EXCL
    # also prevents replacement if a second process creates the same record.
    try:
        device_profiles._directory(device_profiles.BASE)
        folder=device_profiles._directory(device_profiles.BASE/_TOFU_DIR,True)
        path=folder/(host+'.known-hosts')
        try:saved=_tofu_records(host,device_profiles._read(path))
        except FileNotFoundError:saved=None
    except TofuPinError:raise
    except Exception:raise TofuPinError('Недоступно или повреждено локальное хранилище TOFU') from None
    with ExitStack() as stack:
        try:trusted=stack.enter_context(_core_pin(host))
        except CorePinMissing:trusted=None
        # Any other official-store failure is fatal, not permission to TOFU.
        if trusted is not None:
            if saved is not None:
                official=set(device_profiles._read(Path(trusted)).splitlines())
                # Refuse disagreement, including a different key of the same type.
                if not set(saved.splitlines())<=official:raise TofuPinError('Ключ TOFU не совпадает с зарегистрированным ключом')
            yield trusted;return
        if saved is None:
            first=_tofu_scan(host,timeout)
            try:
                device_profiles._new(path,first);device_profiles._fsync_dir(folder)
            except FileExistsError:pass
            except Exception:raise TofuPinError('Не удалось сохранить SSH-ключ TOFU') from None
            try:saved=_tofu_records(host,device_profiles._read(path))
            except Exception:raise TofuPinError('Не удалось проверить сохранённый ключ TOFU') from None
            if saved!=first:raise TofuPinError('Конфликт первого SSH-ключа TOFU')
        # Never scan or overwrite an existing pin. R5 selected()/options()
        # enforce StrictHostKeyChecking=yes, no alternate host-key stores.
        yield str(path)


def _core_password(root, site):
    pwfile = root / '.vault_pass'
    vault = root / 'ansible/vars/core_connection.yml'
    if not (pwfile.is_file() and vault.is_file()) or pwfile.is_symlink() or vault.is_symlink():
        raise RuntimeError('Учётные данные ядра не настроены')
    try:
        proc = subprocess.run(['/usr/bin/ansible-vault', 'view', '--vault-password-file', str(pwfile), str(vault)],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=22, check=False)
        if proc.returncode != 0:
            raise ValueError('vault')
        import yaml
        values = yaml.safe_load(proc.stdout) or {}
        item = (values.get('core_credentials') or {}).get(site) or {}
        username, password = item.get('user'), item.get('password')
        if not (isinstance(username, str) and username and isinstance(password, str) and password):
            raise ValueError('credentials')
        return username, password
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise RuntimeError('Не удалось прочитать учётные данные ядра')


def _inventory(read_yaml, path, site):
    data = read_yaml(path) or {}
    groups = data.get('cisco_sites') or {}
    if not isinstance(groups, dict):
        raise RuntimeError('Ошибка структуры inventory')
    items = next((v for k, v in groups.items() if str(k).strip().upper() == site), [])
    if not isinstance(items, list):
        raise RuntimeError('Ошибка списка устройств')
    return [dict(d, vendor=str(d.get('vendor', 'cisco')).lower()) for d in items if isinstance(d, dict)
            and all(str(d.get(k, '')).strip() for k in ('name', 'host', 'user'))
            and str(d.get('vendor', 'cisco')).lower() in _ALLOWED_SWITCH]


def _add(results, source, neighbors, entries, origin, allowed=None):
    for p in neighbors:
        if not isinstance(p, dict):
            continue
        n = p.get('neighbor') if isinstance(p.get('neighbor'), dict) else p
        if not isinstance(n, dict):
            continue
        local = str(p.get('port') or p.get('local_port') or '')[:80]
        match = None if not local or n.get('ambiguous_ip') or n.get('device_class')=='endpoint' else _match(n, entries)
        scope_status='unknown'
        if n.get('device_class')=='endpoint':scope_status='endpoint'
        elif not local:scope_status='unresolved'
        elif match is not None:
            if allowed is not None and str(match.get('host')) not in allowed:scope_status='external';match=None
            else:scope_status='known' 
        results.append({'source_name': str(source.get('name', ''))[:120],
                        'source_host': str(source.get('host', ''))[:100],
                        'local_port': local,
                        'neighbor_name': str(n.get('name') or n.get('inventory_name') or 'Неизвестное устройство')[:120],
                        'remote_port': str(n.get('remote_port') or '')[:80],
                        'management_ip': _ip(n.get('management_ip') or ''),
                        'inventory_host': str(match.get('host', ''))[:100] if match else '',
                        'scope_status':scope_status,'device_class':str(n.get('device_class') or 'unclassified')[:40],
                        'vendor_hint':str(n.get('vendor_hint') or '')[:20],
                        'protocol': str(n.get('protocol') or n.get('source') or origin).upper()[:12],
                        'vlans': [str(x)[:20] for x in (p.get('vlans') or [])[:80]] if isinstance(p.get('vlans'), list) else []})


def _graph(links, allowed_hosts):
    adjacency = {host: [] for host in allowed_hosts}
    for link in links:
        a, b = link['source_host'], link['inventory_host']
        if a in adjacency and b in adjacency and a != b:
            adjacency[a].append((b, link))
            adjacency[b].append((a, link))
    return adjacency


def _route(links, core, selected, entries):
    """Shortest *observed* LLDP path; never equate absent data with zero hops."""
    names = {str(d['host']): str(d['name']) for d in entries}
    names[str(core['host'])] = str(core['name'])
    start, dest = str(core['host']), str(selected)
    adj = _graph(links, names)
    queue, parents = deque([start]), {start: None}
    edges = {}
    while queue:
        node = queue.popleft()
        for next_host, link in sorted(adj[node], key=lambda item: item[0]):
            if next_host not in parents:
                parents[next_host] = node
                edges[next_host] = link
                queue.append(next_host)
    if dest not in parents:
        return {'found': False, 'hops': None, 'intermediates': None, 'nodes': [], 'segments': [], 'reachable': len(parents)-1}, parents
    hosts = [dest]
    while hosts[-1] != start:
        hosts.append(parents[hosts[-1]])
    hosts.reverse()
    segments = []
    for i in range(1, len(hosts)):
        a, b = hosts[i - 1], hosts[i]
        edge = edges[b]
        forward = edge['source_host'] == a
        segments.append({'from': names[a], 'to': names[b],
                         'local_port': edge['local_port'] if forward else edge['remote_port'],
                         'remote_port': edge['remote_port'] if forward else edge['local_port'],
                         'protocol': edge['protocol']})
    return {'found': True, 'hops': len(hosts)-1, 'intermediates': max(0, len(hosts)-2),
            'nodes': [{'name': names[host], 'host': host} for host in hosts],
            'segments': segments, 'reachable': len(parents)-1}, parents


def _unique_links(links):
    unique, seen = [], set()
    for link in links:
        key = (link['source_host'], link['local_port'].casefold(),
               link['inventory_host'] or link['neighbor_name'].casefold(), link['remote_port'].casefold())
        if key not in seen:
            seen.add(key)
            unique.append(link)
    return unique[:1500]




def _path_to(parents, host, names):
    if host not in parents:
        return []
    chain = [host]
    while parents[chain[-1]] is not None:
        chain.append(parents[chain[-1]])
    return [{'name': names.get(h, 'Устройство'), 'host': h} for h in reversed(chain)]


def _stops(links, core, selected_host, entries, status, cutoff):
    """Return the deepest *confirmed branches*, not a fabricated path to target.

    No one branch is called the target's path unless `_route` confirms it.
    Reasons are attached to the last known node, never to the unknown hop.
    """
    route, parents = _route(links, core, selected_host, entries)
    if route['found']:
        return []
    names = {str(d['host']): str(d['name']) for d in entries}
    names[str(core['host'])] = str(core['name'])
    near = {}
    for edge in links:
        if edge.get('source_host') in parents and not edge.get('inventory_host'):
            source = edge['source_host']
            near.setdefault(source, []).append(edge)
    candidates = []
    for host in parents:
        # Core can be in status if LLDP was unavailable or yielded nothing.
        state = status.get(host)
        chain = _path_to(parents, host, names)
        hops = len(chain)-1
        if state and state not in ('OK', 'NEIGHBORS'):
            candidates.append({'name': names[host], 'host': host, 'hops_from_core': hops,
                               'intermediates_from_core': max(0, hops-1), 'chain': chain,
                               'reason': state, 'port': '', 'unmatched_neighbor': '',
                               'confirmed_to_target': False})
        for edge in near.get(host, [])[:4]:
            candidates.append({'name': names[host], 'host': host, 'hops_from_core': hops,
                               'intermediates_from_core': max(0, hops-1), 'chain': chain,
                               'reason': 'Сосед не сопоставлен с inventory',
                               'port': edge['local_port'],
                               'unmatched_neighbor': edge['neighbor_name'],
                               'confirmed_to_target': False})
        if state is None and host != str(core['host']):
            candidates.append({'name': names[host], 'host': host, 'hops_from_core': hops,
                               'intermediates_from_core': max(0, hops-1), 'chain': chain,
                               'reason': 'Коммутатор не опрошен' + (' (лимит или время)' if cutoff else ''),
                               'port': '', 'unmatched_neighbor': '', 'confirmed_to_target': False})
    if not candidates:
        for host in parents:
            # Frontier leaf: no reachable inventory neighbor, including zero-neighbor success.
            neighbors = _graph(links, names).get(host, [])
            has_new = any(h != parents.get(host) for h, _ in neighbors)
            if not has_new:
                chain = _path_to(parents, host, names)
                candidates.append({'name': names[host], 'host': host,
                                   'hops_from_core': len(chain)-1,
                                   'intermediates_from_core': max(0,len(chain)-2),
                                   'chain': chain, 'reason': 'Дальнейшие LLDP-связи не подтверждены',
                                   'port': '', 'unmatched_neighbor': '',
                                   'confirmed_to_target': False})
    if not candidates:
        chain = _path_to(parents, str(core['host']), names)
        candidates.append({'name': str(core['name']), 'host': str(core['host']),
                           'hops_from_core': 0, 'intermediates_from_core': 0, 'chain': chain,
                           'reason': 'Подтверждённой цепочки к цели нет', 'port': '',
                           'unmatched_neighbor': '', 'confirmed_to_target': False})
    candidates.sort(key=lambda x:(-x['hops_from_core'], x['name'].casefold(),x['port']))
    return candidates[:8]



def _unmatched_discovered(links, core, selected_host, entries):
    """Reported LLDP links that do not match inventory, with *observed* core depth.

    One row represents an observed local-port/remote-neighbor pair, not a unique
    physical device. A non-inventory device is never SSH-probed or auto-enrolled.
    """
    _, reached = _route(links, core, selected_host, entries)
    names = {str(d['host']): str(d['name']) for d in entries}
    names[str(core['host'])] = str(core['name'])
    discovered = []
    for link in links:
        if link.get('inventory_host') or link.get('scope_status') in ('external','endpoint'):
            continue
        source = str(link.get('source_host') or '')
        chain = _path_to(reached, source, names)  # empty when origin has no confirmed core route
        name = str(link.get('neighbor_name') or 'Неизвестное устройство')[:120]
        discovered.append({
            'name': name,
            'source_name': str(link.get('source_name') or names.get(source, 'Устройство'))[:120],
            'local_port': str(link.get('local_port') or '')[:80],
            'remote_port': str(link.get('remote_port') or '')[:80],
            'management_ip': _ip(link.get('management_ip') or ''),
            'protocol': 'LLDP',
            'inventory_status': 'Не добавлен или не распознан в inventory',
            'vendor_hint':link.get('vendor_hint',''),'device_class':link.get('device_class','unclassified'),
            'from_core_hops': len(chain) if chain else None,
            'from_core_intermediates': (len(chain)-1) if chain else None,
            'core_chain': [n['name'] for n in chain] + [name] if chain else [],
            'core_path_confirmed': bool(chain),
        })
    discovered.sort(key=lambda n: (not n['core_path_confirmed'],
                                   n['from_core_hops'] if n['from_core_hops'] is not None else 999,
                                   n['source_name'].casefold(), n['local_port'].casefold(),
                                   n['name'].casefold()))
    return discovered[:300]


def _frontier(links, core_host, target_host, by_host, queried, capacity, target_first):
    """Alternate the two observed components, prioritising their nearest unqueried nodes."""
    adj = _graph(links, set(by_host) | {core_host})
    def walk(start):
        queue = deque([start]); seen = {start}; result = []
        while queue:
            node = queue.popleft()
            if node in by_host and node not in queried:
                result.append(node)
            for neighbor, _ in sorted(adj[node], key=lambda item: item[0]):
                if neighbor not in seen:
                    seen.add(neighbor); queue.append(neighbor)
        return deque(result)
    sides = [walk(target_host), walk(core_host)] if target_first else [walk(core_host), walk(target_host)]
    result = []; seen = set()
    while len(result) < capacity and any(sides):
        for side in sides:
            while side and side[0] in seen:
                side.popleft()
            if side and len(result) < capacity:
                host = side.popleft(); seen.add(host); result.append(host)
    return result


# R5: route search with ephemeral, authenticated LLDP switch candidates.
# No inventory updates; LLDP port names are evidence, not commands.
_PORT_RX=re.compile(r'(?i)^(?:(?:Ethernet|Eth|FastEthernet|Fa|GigabitEthernet|Gi|GE|XGigabitEthernet|XGE|10GE|25GE|40GE|100GE|TenGigabitEthernet|Te|TwentyFiveGigE|Twe|FortyGigabitEthernet|Fo|HundredGigabitEthernet|Hu|Port-channel|Po|Eth-Trunk|Bridge-Aggregation|Trk)\s*\d+(?:[/.:]\d+)*|\d+(?:[:/]\d+){0,2})$')
_MAC_RX=re.compile(r'(?i)^(?:[0-9a-f]{12}|[0-9a-f]{4}(?:[.:-][0-9a-f]{4}){2}|[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})$')

def _port(v):
    s=str(v or '').strip()
    if not _PORT_RX.fullmatch(s) or _MAC_RX.fullmatch(s):return ''
    for pattern,short in [('XGigabitEthernet','xge'),('TenGigabitEthernet','te'),('TwentyFiveGigE','twe'),('FortyGigabitEthernet','fo'),('HundredGigabitEthernet','hu'),('GigabitEthernet','gi'),('FastEthernet','fa'),('Ethernet','eth'),('Port-channel','po'),('Eth-Trunk','eth-trunk'),('GE','gi')]:
        s=re.sub(r'^'+pattern+r'(?=\s*\d)',short,s,flags=re.I)
    return re.sub(r'\s+','',s).casefold()

def _valid_management_ipv4(host):
    # No CIDR allowlist: admit canonical IPv4 unicast management addresses only.
    # Never enumerate subnets; callers must have an LLDP switch observation.
    try:a=ipaddress.IPv4Address(host)
    except (ValueError,TypeError):return False
    return str(a)==host and a.packed[0]!=0 and not (a.is_multicast or a.is_loopback or a.is_link_local or a.is_unspecified or a.is_reserved)

def _confirmed_route(core,target,nodes,observations,checked,metadata=None):
    """Only reciprocal LLDP port pairs; never infer a link from an IP alone.
    Both remote port IDs must identify the corresponding local ports.
    An opaque MAC-only remote ID cannot prove a port pair.
    """
    metadata=metadata or {};by_pair={}
    for a,b,lp,rp in observations:
        if a==b or a not in checked or b not in checked or not _port(lp):continue
        by_pair.setdefault((a,b),set()).add((lp,rp))
    adj={h:[] for h in checked}
    for (a,b),left in sorted(by_pair.items()):
        if a>=b:continue
        right=by_pair.get((b,a),set());valid=[]
        for lp,rp in left:
            for lp2,rp2 in right:
                x,y=_port(rp),_port(rp2);p,q=_port(lp),_port(lp2)
                if x==q and y==p:
                    valid.append((lp,lp2))
        # Distinct links may be a LAG or redundant paths: if more than one pair
        # between the same two switches, don't pick an arbitrary member.
        valid=list(set(valid))
        if not valid:continue
        # Translate physical LLDP ports to independently reported aggregate IDs.
        def endpoint(host,p):
            meta=metadata.get(host,{})
            agg=(meta.get('lag') or {}).get(_port(p),'');logical=agg if _port(agg) else p
            mode=(meta.get('modes') or {}).get(_port(logical)) or (meta.get('modes') or {}).get(_port(p),'')
            stp=(meta.get('stp') or {}).get(_port(logical)) or (meta.get('stp') or {}).get(_port(p),[])
            score=(3 if mode in ('trunk','tagged','hybrid') else 0)+(2 if 'forwarding' in stp else 0)-(4 if stp==['not_forwarding'] else 0)-(8 if mode=='down' else 0)
            return logical,score,bool(meta.get('lag_checked')),mode,stp
        groups={}
        for lp,rp in valid:
            if any(x==a and _port(p)==_port(lp) and (y!=b or (_port(q) and _port(q)!=_port(rp))) for x,y,p,q in observations):continue
            if any(x==b and _port(p)==_port(rp) and (y!=a or (_port(q) and _port(q)!=_port(lp))) for x,y,p,q in observations):continue
            x,y=endpoint(a,lp),endpoint(b,rp)
            if x[3]=='down' or y[3]=='down':continue
            key=(_port(x[0]),_port(y[0]));item=groups.setdefault(key,{'left':x,'right':y,'physical':[]});item['physical'].append((lp,rp))
        if not groups:continue
        ranked=sorted(groups.values(),key=lambda g:(-(g['left'][1]+g['right'][1]),g['left'][0],g['right'][0]))
        if len(ranked)>1 and sum(e[1] for e in (ranked[0]['left'],ranked[0]['right']))==sum(e[1] for e in (ranked[1]['left'],ranked[1]['right'])):
            # Multiple independent equally supported links: cannot select a member.
            continue
        g=ranked[0];lp,rp=g['left'][0],g['right'][0]
        # If both LLDP member pairs were resolved to same logical aggregate,
        # the logical ports are the correct handles for manual VLAN work.
        g['physical']=sorted(set(g['physical']));g['lag_checked']=g['left'][2] and g['right'][2]
        adj[a].append((b,lp,rp,g));adj[b].append((a,rp,lp,dict(g,left=g['right'],right=g['left'],physical=[(y,x) for x,y in g['physical']])))
    if core not in adj or target not in adj:return None
    # Prefer links with observed trunk/forwarding state, then shortest chain.
    # This is a physical planning path, not a proof of future VLAN forwarding.
    import heapq
    parents={core:None};costs={core:0};edges={};queue=[(0,core)]
    while queue:
        cost,h=heapq.heappop(queue)
        if cost!=costs[h]:continue
        for other,lp,rp,g in sorted(adj[h],key=lambda x:(x[0],x[1],x[2])):
            weight=20-g['left'][1]-g['right'][1]
            new=cost+weight
            if new<costs.get(other,float('inf')):costs[other]=new;parents[other]=h;edges[other]=(lp,rp,g);heapq.heappush(queue,(new,other))
    if target not in parents:return None
    chain=[target]
    while chain[-1]!=core:chain.append(parents[chain[-1]])
    chain.reverse();segments=[]
    for a,b in zip(chain,chain[1:]):
        lp,rp,g=edges[b]
        segments.append({'from':nodes[a]['name'],'to':nodes[b]['name'],'local_port':lp,'remote_port':rp,'protocol':'LLDP',
                         'physical_pairs':g['physical'],'lag_checked':g['lag_checked'],'local_mode':g['left'][3],'remote_mode':g['right'][3],
                         'local_stp':g['left'][4],'remote_stp':g['right'][4]})
    return {'found':True,'hops':len(chain)-1,'intermediates':max(0,len(chain)-2),
            'nodes':[{'host':h,'name':nodes[h]['name'],'unknown':bool(nodes[h].get('_new'))} for h in chain],
            'segments':segments,'lag_checked':all(e['lag_checked'] for e in segments)}

def run_discovery(root,site,selected_host,read_yaml,load_password,refresh=False):
    root=Path(root)
    if not re.fullmatch(r'[A-Z0-9_-]{2,12}',site):raise ValueError('Неизвестный объект')
    inventory_path=root/'ansible/inventory/cisco_devices.yml'
    entries=_inventory(read_yaml,inventory_path,site)
    if not any(str(d['host'])==selected_host for d in entries):raise ValueError('Коммутатор не принадлежит выбранному объекту')
    with _LOCK:
        if _BUSY:raise RuntimeError('Поиск уже выполняется')
        _BUSY.add(site)
    lock=None
    try:
        import fcntl,hashlib,hmac,secrets
        device_profiles._directory(device_profiles.BASE)
        lock=os.fdopen(device_profiles._open(device_profiles.BASE/'.lldp-engine.lock',os.O_RDWR|os.O_CREAT),'r+b')
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise RuntimeError('Поиск уже выполняется') from None
        inv=read_yaml(inventory_path) or {};groups=inv.get('cisco_sites') or {}
        if not isinstance(groups,dict) or any(not isinstance(ds,list) for ds in groups.values()):raise RuntimeError('Ошибка структуры Inventory')
        cores=(read_yaml(root/'ansible/inventory/core_devices.yml') or {}).get('core_devices') or []
        cs=[c for c in cores if isinstance(c,dict) and str(c.get('site','')).upper()==site and c.get('vendor') in _ALLOWED_CORE and all(c.get(k) for k in ('host','name','user'))]
        if len(cs)!=1:raise RuntimeError('Для объекта не настроено одно ядро Cisco')
        core=cs[0];ch=str(core['host']);all_entries=[d for ds in groups.values() for d in ds if isinstance(d,dict) and d.get('host')]+[c for c in cores if isinstance(c,dict) and c.get('host')]
        counts={}
        for d in all_entries:counts[str(d['host'])]=counts.get(str(d['host']),0)+1
        if counts.get(ch)!=1 or counts.get(selected_host)!=1:raise RuntimeError('Неоднозначный адрес ядра или цели')
        nodes={str(d['host']):d for d in entries if counts.get(str(d['host']))==1};nodes[ch]=core
        cli=root/'ansible/scripts/switch_map_core_neighbors.py'
        if not cli.is_file() or cli.is_symlink():raise RuntimeError('Отсутствует модуль опроса LLDP')
        seen=set();checked=set();failed={};observations=set();pending_sightings=[];metadata={};match_cache={};known_identities=[(d,*_device_identities(d)) for d in all_entries];blocked=set();unknown_count=0;pin_block=False;conflicts=set();partial=False
        known_ips={ip for _,_,ips in known_identities for ip in ips}
        salt=secrets.token_bytes(32);loaded=False;old_pwd=None
        def legacy():
            nonlocal loaded,old_pwd
            if not loaded:loaded=True;old_pwd=load_password()
            return old_pwd
        def resolve(n):
            nonlocal unknown_count
            if n.get('device_class')=='endpoint' or n.get('ambiguous_ip'):return ''
            h=_ip(n.get('management_ip',''));name=_dns_identity(n.get('name',''))
            mk=(str(n.get('management_ip','')),str(n.get('name','')),str(n.get('inventory_name','')))
            if mk not in match_cache:match_cache[mk]=_match(n,all_entries)
            existing=match_cache[mk]
            if existing is not None:
                dest=str(existing['host']);return dest if dest in nodes else ''
            # Never reinterpret a conflicting inventory identity as a new device.
            if h in known_ips or _name_matches(name,known_identities):return ''
            if not h and n.get('management_ip'):return ''
            if not h and name and not _ip(name) and not _MAC_RX.fullmatch(name):
                unknown=[(d,*_device_identities(d)) for d in nodes.values() if d.get('_new')]
                candidates=[str(unknown[i][0]['host']) for i in _name_matches(name,unknown)]
                return candidates[0] if len(candidates)==1 else ''
            if not h or not name or _ip(name) or _MAC_RX.fullmatch(name):return ''
            if n.get('device_class')!='network_candidate' or n.get('vendor_hint') not in _ALLOWED_SWITCH:return ''
            if not _valid_management_ipv4(h):return ''
            if h in nodes:
                d=nodes[h]
                if not _name_matches(name,[(d,*_device_identities(d))]) or d['vendor']!=n['vendor_hint']:conflicts.add(h);return ''
            else:
                if len(nodes)>1000 or unknown_count>=64:return ''
                if any(d.get('_new') and _name(d['name'])==_name(name) and ip!=h for ip,d in nodes.items()):return ''
                nodes[h]={'host':h,'name':name,'vendor':n['vendor_hint'],'_new':True};unknown_count+=1
            return h
        def record(host,raw):
            nonlocal partial,pending_sightings
            partial|=bool(raw.get('partial'))
            rows=[(host,n) for n in (raw.get('neighbors') or [])[:400] if isinstance(n,dict) and _port(n.get('local_port'))]
            previous_count=unknown_count
            for src,n in rows:
                dest=resolve(n)
                if dest and dest!=src:observations.add((src,dest,str(n['local_port'])[:80],str(n.get('remote_port',''))[:80]))
                elif not n.get('management_ip') and n.get('device_class')!='endpoint' and len(pending_sightings)<8000:pending_sightings.append((src,n))
            if unknown_count!=previous_count:
                unresolved=[]
                for src,n in pending_sightings:
                    dest=resolve(n)
                    if dest and dest!=src:observations.add((src,dest,str(n['local_port'])[:80],str(n.get('remote_port',''))[:80]))
                    else:unresolved.append((src,n))
                pending_sightings=unresolved
        def inspect(h,remaining):
            nonlocal pin_block
            d=nodes[h];seen.add(h)
            try:
                if h==ch:
                    with _core_pin(h) as pin:
                        user,pw=_core_password(root,site);raw,error=_probe(cli,dict(d,user=user),pw,min(85,remaining),core=True,pin=pin)
                else:
                    if d.get('_new'):
                        # Re-check all inventory on each unknown probe: do not follow a moved host.
                        if (read_yaml(inventory_path) or {})!=inv or ((read_yaml(root/'ansible/inventory/core_devices.yml') or {}).get('core_devices') or [])!=cores:raise RuntimeError('Inventory или список ядер изменились; повторите поиск')
                        try:
                            started=time.monotonic()
                            with _unknown_pin(h,site,min(7,remaining)) as pin:
                                left=remaining-(time.monotonic()-started)
                                if left<3:failed[h]='Исчерпан бюджет поиска';return
                                user,pw=device_profiles.universal();tag=hmac.new(salt,(user+'\0'+pw).encode(),hashlib.sha256).digest()
                                if tag in blocked:failed[h]='Повторный вход остановлен';return
                                raw,error=_probe(cli,dict(d,user=user),pw,min(60,left),core=True,pin=pin)
                        except CorePinError as e:pin_block=True;failed[h]=str(e);return
                        if raw is not None and raw.get('verified_vendor')!=d['vendor']:failed[h]='Производитель не подтверждён';return
                    else:
                        if sum(x==d for x in _inventory(read_yaml,inventory_path,site))!=1:raise RuntimeError('Inventory изменился; повторите поиск')
                        user,pw,pin=device_profiles.shield_credentials(d,legacy);tag=hmac.new(salt,(user+'\0'+pw).encode(),hashlib.sha256).digest()
                        if tag in blocked:failed[h]='Повторный вход остановлен';return
                        raw,error=_probe(cli,dict(d,user=user),pw,min(60,remaining),core=True,pin=pin)
                    if raw is None and error in (_PROBE_ERRORS['SSH_AUTH'],_PROBE_ERRORS['TIMEOUT']):blocked.add(tag)
                if raw is None:failed[h]=error or 'Нет ответа LLDP';return
                checked.add(h);metadata[h]=raw.get('route_meta') or {};record(h,raw)
            except CorePinError as e:failed[h]=str(e)
            except Exception:failed[h]='SSH-профиль или опрос недоступен'
        def component(start):
            # Optimistic graph used ONLY to schedule probes, not to render a path.
            adj={h:set() for h in nodes}
            for a,b,lp,rp in observations:
                if a in adj and b in adj:adj[a].add(b);adj[b].add(a)
            q=deque([start]);visited={start};out=[]
            while q:
                h=q.popleft()
                if h not in seen and h not in conflicts:out.append(h)
                for n in sorted(adj[h]):
                    if n not in visited:visited.add(n);q.append(n)
            return out
        inspect(ch,85)
        deadline=time.monotonic()+_MAX_SCAN_SECONDS
        if ch in checked:inspect(selected_host,min(60,max(1,deadline-time.monotonic())))
        turn=0;route=None
        while ch in checked:
            route=_confirmed_route(ch,selected_host,nodes,observations,checked-conflicts,metadata)
            # A fully reciprocal physical chain is enough for the manual task.
            if route and route.get('found'):break
            if route and route.get('ambiguous'):break
            if len(seen)-1>=_MAX_ACCESS_QUERIES or time.monotonic()>=deadline:break
            a,b=component(ch),component(selected_host)
            candidates=(a or b) if turn%2==0 else (b or a)
            if not candidates:break
            inspect(candidates[0],max(1,deadline-time.monotonic()));turn+=1
        if not route or not route.get('found'):
            if route and route.get('ambiguous'):reason='Найдено несколько подтверждённых путей; однозначный маршрут не определён.'
            elif ch not in checked:reason=failed.get(ch,'Ядро не ответило')
            elif pin_block:reason='Не удалось подтвердить SSH-ключ нового коммутатора; маршрут не подтверждён.'
            elif len(seen)-1>=_MAX_ACCESS_QUERIES or time.monotonic()>=deadline:reason='Достигнут лимит поиска; полный маршрут не подтверждён.'
            elif failed:reason='Не все необходимые коммутаторы ответили; маршрут не подтверждён.'
            else:reason='Не удалось подтвердить оба порта каждого участка LLDP.'
            route={'found':False,'reason':reason,'nodes':[],'segments':[]}
        return {'ok':True,'target_host':selected_host,'route':route,'partial':not route['found'],'core_checked':ch in checked,'access_checked':len(seen)-1,'method':'SSH_LLDP_R5','links':[],'unknown_devices':[],'stops':[]}
    finally:
        if lock is not None:lock.close()
        with _LOCK:_BUSY.discard(site)
