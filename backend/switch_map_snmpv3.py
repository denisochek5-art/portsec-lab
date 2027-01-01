#!/usr/bin/env python3
"""Read-only SNMPv3 LLDP/CDP walk (Net-SNMP); never passes secrets in argv.

Configuration is *opt in*, encrypted in Ansible Vault.  This module does not
install SNMP utilities, configure switches, or accept arbitrary SNMP targets.
"""
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

LLDP_REMOTE = '.1.0.8802.1.1.2.1.4.1.1'
LLDP_LOCAL = '.1.0.8802.1.1.2.1.3.7.1'
LLDP_MGMT = '.1.0.8802.1.1.2.1.4.2.1.4'
CISCO_CDP = '.1.3.6.1.4.1.9.9.23.1.2.1.1'
IF_NAME = '.1.3.6.1.2.1.31.1.1.1.1'
_VARBIND = re.compile(r'^\s*\.?([0-9]+(?:\.[0-9]+)+)\s*=\s*(.*)$')
_HEX = re.compile(r'^(?:[a-fA-F0-9]{2}\s*)+$')
_SECURITY_NAME = re.compile(r'^[A-Za-z0-9_.@-]{1,64}$')
_MAX_OUTPUT = 2_000_000
_MAX_NEIGHBORS = 350


def available():
    return bool(shutil.which('snmpbulkwalk'))


def credentials(root, site):
    """Return validated site authPriv credentials or None if not configured."""
    root = Path(root)
    pwd_file = root / '.vault_pass'
    vault_file = root / 'ansible/vars/snmp_discovery.yml'
    if not available() or not pwd_file.is_file() or not vault_file.is_file():
        return None
    if pwd_file.is_symlink() or vault_file.is_symlink():
        return None
    try:
        # Refuse plaintext credentials; configuration must be encrypted.
        with vault_file.open('rb') as fh:
            vault_header = fh.read(32)
        if not vault_header.startswith(b'$ANSIBLE_VAULT;'):
            return None
        proc = subprocess.run(['/usr/bin/ansible-vault', 'view',
                               '--vault-password-file', str(pwd_file), str(vault_file)],
                              capture_output=True, text=True, timeout=15, check=False)
        if proc.returncode != 0 or len(proc.stdout) > 65536:
            return None
        import yaml
        obj = yaml.safe_load(proc.stdout) or {}
        site_map = obj.get('snmp_discovery') or {}
        if not isinstance(site_map, dict):
            return None
        creds = site_map.get(site)
        if not isinstance(creds, dict):
            return None
        user = creds.get('user')
        ap = creds.get('auth_password')
        pp = creds.get('priv_password')
        auth = str(creds.get('auth_protocol', 'SHA')).upper()
        priv = str(creds.get('priv_protocol', 'AES')).upper()
        if (not isinstance(user, str) or not _SECURITY_NAME.fullmatch(user)
            or not isinstance(ap, str) or not isinstance(pp, str)
            or not (8 <= len(ap) <= 128 and 8 <= len(pp) <= 128)
            or any(x in ap for x in '\r\n\x00') or any(x in pp for x in '\r\n\x00')
            or auth not in ('SHA', 'SHA-256') or priv != 'AES'):
            return None
        return {'user': user, 'auth_password': ap, 'priv_password': pp,
                'auth_protocol': auth, 'priv_protocol': priv}
    except (OSError, ValueError, subprocess.TimeoutExpired, ImportError):
        return None


def _value(item):
    """Decode textual Net-SNMP varbind format, including Hex-STRING."""
    item = item.strip()
    if ': ' in item:
        tag, val = item.split(': ', 1)
    else:
        return ''
    tag, val = tag.upper(), val.strip()
    if tag in ('HEX-STRING', 'HEX STRING'):
        if not _HEX.fullmatch(val):
            return ''
        try:
            raw = bytes.fromhex(val)
            return raw.decode('utf-8', 'replace').strip('\x00') if len(raw) != 4 else raw
        except ValueError:
            return ''
    if tag in ('STRING', 'OCTET STRING'):
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1].replace('\\"', '"').replace('\\\\', '\\')
        return val[:255]
    if tag in ('INTEGER', 'GAUGE32', 'COUNTER32', 'UNSIGNED32'):
        m = re.search(r'(?<!\d)\d+(?!\d)', val)
        return int(m.group()) if m else ''
    return ''


def _parse(raw, subtree):
    tree = subtree.lstrip('.').split('.')
    values = {}
    for line in raw.splitlines()[:10000]:
        m = _VARBIND.match(line[:2000])
        if not m:
            continue
        oid = m.group(1).split('.')
        if len(oid) <= len(tree) or oid[:len(tree)] != tree:
            continue
        v = _value(m.group(2))
        if v != '':
            values[tuple(int(x) for x in oid[len(tree):])] = v
    return values


def _text(value):
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace').strip('\x00')[:120]
    return str(value or '').strip()[:120]


def _ipv4(raw):
    try:
        if isinstance(raw, bytes) and len(raw) == 4:
            addr = ipaddress.IPv4Address(raw)
        elif isinstance(raw, str):
            addr = ipaddress.IPv4Address(raw)
        else:
            return ''
        return str(addr) if not addr.is_unspecified and not addr.is_multicast else ''
    except ipaddress.AddressValueError:
        return ''


def _lldp(remote, local, management):
    loc = {}
    for (column, port_id), value in local.items():
        if column in (3, 4):
            loc.setdefault(port_id, {})[column] = _text(value)
    by_record = {}
    for suffix, value in remote.items():
        if len(suffix) != 4:
            continue
        col, timemark, lport, nindex = suffix
        if col in (7, 8, 9):
            by_record.setdefault((timemark, lport, nindex), {})[col] = _text(value)
    for suffix in management:
        # lldpRemManAddrIfId index = timeMark.localPort.remIndex.subtype.length.address
        if len(suffix) == 9 and suffix[3] == 1 and suffix[4] == 4:
            octets = suffix[5:9]
            if len(octets) == 4 and all(0 <= x <= 255 for x in octets):
                record = (suffix[0], suffix[1], suffix[2])
                by_record.setdefault(record, {})['ip'] = _ipv4(bytes(octets))
    result = []
    for (_, local_id, _), item in sorted(by_record.items()):
        name = item.get(9, '')
        ip = item.get('ip', '')
        if not name and not ip:
            continue
        port = loc.get(local_id, {}).get(3) or loc.get(local_id, {}).get(4)
        # Never replace an unknown physical interface with an invented one.
        if not port:
            port = 'LLDP-port-' + str(local_id)
        result.append({'local_port': port[:80], 'name': name,
                       'remote_port': item.get(7) or item.get(8) or '',
                       'management_ip': ip, 'protocol': 'LLDP'})
        if len(result) >= _MAX_NEIGHBORS:
            break
    return result


def _cdp(cache, ifnames):
    by_record = {}
    for suffix, value in cache.items():
        if len(suffix) != 3:
            continue
        col, ifindex, entry_id = suffix
        if col in (4, 6, 7, 17, 20):
            by_record.setdefault((ifindex, entry_id), {})[col] = value
    result = []
    for (ifidx, _), item in sorted(by_record.items()):
        name = _text(item.get(17) or item.get(6))
        ip = _ipv4(item.get(20)) or _ipv4(item.get(4))
        if not name and not ip:
            continue
        port = _text(ifnames.get((ifidx,))) or 'ifIndex-' + str(ifidx)
        result.append({'local_port': port[:80], 'name': name,
                       'remote_port': _text(item.get(7))[:80], 'management_ip': ip,
                       'protocol': 'CDP'})
        if len(result) >= _MAX_NEIGHBORS:
            break
    return result


def _walk(binary, host, base, confdir):
    # No command line credentials and no shell, even in error conditions.
    env = dict(os.environ, SNMPCONFPATH=confdir, SNMP_PERSISTENT_DIR=confdir)
    args = [binary, '-v3', '-On', '-m', '', '-r', '0', '-t', '2', '-Cr', '15',
            'udp:' + host + ':161', base]
    try:
        proc = subprocess.run(args, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, timeout=6, check=False)
        if proc.returncode != 0 or len(proc.stdout) > _MAX_OUTPUT:
            return {}
        return _parse(proc.stdout, base)
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return {}


def query(device, auth):
    """Return neighbors or None. Never accepts host outside numeric IPv4 inventory."""
    try:
        host = str(ipaddress.IPv4Address(str(device['host']).strip()))
    except (KeyError, ipaddress.AddressValueError):
        return None
    binary = shutil.which('snmpbulkwalk')
    if not binary or not isinstance(auth, dict):
        return None
    try:
        with tempfile.TemporaryDirectory(prefix='portsec_snmpv3_') as temp:
            cfg = Path(temp) / 'snmp.conf'
            # Credentials may contain spaces/special chars; Net-SNMP token requires
            # a quoted string with the escape rules below. No newline is permitted.
            def quoted(value):
                return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'
            lines = [
                'defVersion 3',
                'defSecurityName ' + auth['user'],
                'defSecurityLevel authPriv',
                'defAuthType ' + auth['auth_protocol'],
                'defPrivType ' + auth['priv_protocol'],
                'defAuthPassphrase ' + quoted(auth['auth_password']),
                'defPrivPassphrase ' + quoted(auth['priv_password']),
            ]
            cfg.write_text('\n'.join(lines)+'\n', encoding='utf-8')
            cfg.chmod(0o600)
            # Resolve remote and local LLDP ports first; CDP adds Cisco coverage.
            remote = _walk(binary, host, LLDP_REMOTE, temp)
            cdp = _walk(binary, host, CISCO_CDP, temp)
            local = _walk(binary, host, LLDP_LOCAL, temp) if remote else {}
            management = _walk(binary, host, LLDP_MGMT, temp) if remote else {}
            ifnames = _walk(binary, host, IF_NAME, temp) if cdp else {}
        neighbors = _lldp(remote, local, management) + _cdp(cdp, ifnames)
        return {'ok': True, 'neighbors': neighbors, 'protocols': ['SNMPv3/LLDP', 'SNMPv3/CDP']} if neighbors else None
    except (OSError, ValueError, KeyError):
        return None
