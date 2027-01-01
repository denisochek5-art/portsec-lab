"""ACTIONS-92 v1. Short-lived, in-process READ-ONLY lookup cache.

Not used by execution adapters. Invalidation and signature checks are deliberate.
No passwords, tokens, or network configuration are persisted to disk.
"""
import copy
import os
import re
import threading
import time
from collections import OrderedDict
from pathlib import Path

ROOT = Path('/opt/portsec')
_LOCK = threading.RLock()
_VALUES = OrderedDict()
_GENERATION = 0
_LAST_SIGNATURE = None
_CAPACITY = 48
_WATCHED = (
    ROOT / 'ansible/inventory/cisco_devices.yml',
    ROOT / 'ansible/inventory/core_devices.yml',
    ROOT / 'ansible/vars/cisco_connection.yml',
    ROOT / 'ansible/vars/core_connection.yml',
    ROOT / '.vault_pass',
    ROOT / 'ansible/scripts/cisco_legacy_cli.py',
    ROOT / 'ansible/scripts/extreme_exos_cli.py',
    ROOT / 'ansible/scripts/huawei_vrp_cli.py',
    ROOT / 'ansible/scripts/nxos_core_lookup.py',
    ROOT / 'ansible/scripts/cisco_ios_core_lookup.py',
)


def _ttl():
    try:
        value = int(os.environ.get('PORTSEC_READONLY_CACHE_TTL', '15'))
    except (ValueError, TypeError):
        value = 15
    return min(30, max(0, value))


def _signature():
    # Fail closed: no cache when an input file is unreadable or absent.
    signatures = []
    for path in _WATCHED:
        try:
            st = path.stat()
        except OSError:
            return None
        signatures.append((st.st_ino, st.st_mtime_ns, st.st_size))
    return tuple(signatures)


def _mac(value):
    return re.sub('[^0-9a-f]', '', str(value or '').lower())


def _device_key(item):
    return (str(item.get('host','')), str(item.get('name','')),
            str(item.get('user','')), str(item.get('vendor','')))


def _lookup(prefix, key):
    sig = _signature()
    generation = _sync_signature(sig)
    if _ttl() <= 0 or sig is None:
        return None, generation
    full_key = (prefix, key, sig)
    with _LOCK:
        entry = _VALUES.get(full_key)
        if not entry:
            return None, _GENERATION
        expires, gen, data = entry
        if gen != _GENERATION or expires <= time.monotonic():
            _VALUES.pop(full_key, None)
            return None, _GENERATION
        _VALUES.move_to_end(full_key)
        return copy.deepcopy(data), _GENERATION


def _generation():
    with _LOCK:
        return _GENERATION


def _sync_signature(signature):
    global _GENERATION, _LAST_SIGNATURE
    with _LOCK:
        if signature != _LAST_SIGNATURE:
            _LAST_SIGNATURE = signature
            _GENERATION += 1
            _VALUES.clear()
        return _GENERATION


def _store(prefix, key, value, generation):
    ttl = _ttl()
    if not ttl:
        return
    sig = _signature()
    _sync_signature(sig)
    if sig is None:
        return
    with _LOCK:
        if generation != _GENERATION:
            return  # an operator action started while SSH was in flight
        full_key = (prefix, key, sig)
        _VALUES[full_key] = (time.monotonic() + ttl, _GENERATION, copy.deepcopy(value))
        _VALUES.move_to_end(full_key)
        while len(_VALUES) > _CAPACITY:
            _VALUES.popitem(last=False)


def invalidate_all():
    global _GENERATION
    with _LOCK:
        _GENERATION += 1
        _VALUES.clear()


def get_switch_results(site, mac, devices):
    key = (str(site).upper(), _mac(mac), tuple(_device_key(d) for d in devices))
    return _lookup('access', key)


def put_switch_results(site, mac, devices, results, generation):
    if len(results) != len(devices) or not all(r.get('ok') for r in results):
        return  # never store an incomplete or failed network scan
    if not any(
        r.get('mac_entries') or r.get('blackhole_entries')
        or r.get('violation_records') or r.get('static_flap_records')
        for r in results
    ):
        return  # never cache absence of a client
    key = (str(site).upper(), _mac(mac), tuple(_device_key(d) for d in devices))
    _store('access', key, results, generation)


def query_core_cached(query_fn, device, mac, password, allow_cache=True):
    # IPv4 searches must never reuse the MAC→IP response: fresh ARP may
    # identify a new address for the same MAC during the TTL.
    if not allow_cache:
        return query_fn(device, mac, password)
    key = (_device_key(device), str(device.get('site', '')).upper(), _mac(mac))
    result, generation = _lookup('core', key)
    if result is not None:
        return result
    result = query_fn(device, mac, password)
    if (isinstance(result, dict) and result.get('ok')
            and (result.get('matches') or result.get('l2_only'))):
        _store('core', key, result, generation)
    return result
