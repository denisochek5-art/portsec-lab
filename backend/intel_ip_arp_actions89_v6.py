#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ACTIONS-89 v6: read-only IPv4 -> unique MAC resolution from a site's core.

Does not change switch configuration. Uses the same core inventory and the
credentials already loaded by the main application, never logs SSH transcripts.
"""
import ipaddress
import re

try:
    import pexpect
except ImportError:
    pexpect = None


MAC_PATTERN = re.compile(
    r'(?i)(?<![0-9a-f])(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}(?![0-9a-f])'
    r'|(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])'
    r'|(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])'
)
IP_PATTERN = re.compile(r'(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])')
PROMPT = re.compile(r'(?m)(?:^|[\r\n])[^\r\n]{1,100}[#>]\s*$')
PASSWORD = re.compile(r'(?i)(?:password|passphrase|пароль):\s*$')
INVALID = re.compile(r'(?i)(?:invalid command|invalid input|incomplete command|unknown command|ambiguous command|% invalid|error:.*(?:syntax|invalid))')


class IpResolutionError(RuntimeError):
    """Safe operator-readable failure reason; never embeds SSH output."""


def normalize_ipv4(value):
    """Strict IPv4 validation; no shell commands can originate from user text."""
    value = str(value or '').strip()
    try:
        ip = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise IpResolutionError('Некорректный IPv4-адрес клиента.')
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise IpResolutionError('Этот IPv4-адрес не подходит для поиска клиента в ARP.')
    return str(ip)


def is_ipv4_request(value):
    """Distinguish four decimal octets from MAC suffix and Cisco dotted MAC."""
    value = str(value or '').strip()
    return bool(re.fullmatch(r'\d{1,3}(?:\.\d{1,3}){3}', value))


def parse_ip_arp(output, sought_ip):
    """Return a sorted set of full, verified MACs on lines containing exact IPv4.

    Includes Cisco NX-OS ('IP AGE MAC VLAN') and IOS ('Internet IP AGE MAC ARPA VLAN').
    Ignore incomplete ARP, command echoes, prompt, partial IP matches and unrelated lines.
    """
    sought_ip = normalize_ipv4(sought_ip)
    found = set()
    for line in str(output or '').splitlines():
        line = line.strip()
        if not line or line.startswith(('show ', 'terminal ')):
            continue
        if INVALID.search(line):
            continue
        if sought_ip not in IP_PATTERN.findall(line):
            continue
        if re.search(r'(?i)incomplete|unresolved|pending', line):
            continue
        matches = MAC_PATTERN.findall(line)
        for item in matches:
            key = re.sub('[^a-f0-9]', '', item.lower())
            if len(key) == 12 and int(key, 16) != 0:
                found.add(key)
    return sorted(found)


def _exchange(child, cmd, timeout=22):
    child.sendline(cmd)
    transcript = []
    # Limit paging while never storing raw text outside the function.
    for _ in range(12):
        match = child.expect([PROMPT, r'(?i)--More--|\(q to quit\)', pexpect.EOF, pexpect.TIMEOUT], timeout=timeout)
        transcript.append(child.before or '')
        if match == 0:
            return ''.join(transcript)
        if match == 1:
            child.send(' ')
            continue
        if match == 2:
            raise IpResolutionError('SSH-соединение с ядром было закрыто во время ARP-опроса.')
        raise IpResolutionError('Тайм-аут ARP-опроса ядра.')
    raise IpResolutionError('Слишком длинный вывод ARP; опрос остановлен безопасно.')


def _connect(core, username, password):
    if pexpect is None:
        raise IpResolutionError('На сервере отсутствует Python-модуль pexpect.')
    host = str(core.get('host', '')).strip()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        raise IpResolutionError('IP ядра некорректен в core_devices.yml.')
    username = str(username or '').strip()
    if not username or not re.fullmatch(r'[\w.@-]{1,80}', username):
        raise IpResolutionError('Недопустимое имя пользователя ядра в Vault.')
    if not isinstance(password, str) or not password:
        raise IpResolutionError('Не настроен пароль ядра.')

    command = '/usr/bin/ssh'
    args = [
        '-tt', '-o', 'ConnectTimeout=12', '-o', 'NumberOfPasswordPrompts=1',
        '-o', 'BatchMode=no', '-o', 'PubkeyAuthentication=no',
        '-o', 'PreferredAuthentications=password,keyboard-interactive',
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=2',
        '-o', 'HostKeyAlgorithms=+ssh-rsa',
        '-o', 'PubkeyAcceptedAlgorithms=+ssh-rsa',
        '-o', 'KexAlgorithms=+diffie-hellman-group14-sha1',
        '-l', username, host,
    ]
    child = pexpect.spawn(command, args, encoding='utf-8', codec_errors='replace', timeout=25, maxread=65536)
    child.delaybeforesend = 0.05
    try:
        for _ in range(7):
            match = child.expect([
                PASSWORD,
                PROMPT,
                r'(?i)are you sure you want to continue connecting',
                r'(?i)permission denied|authentication failed|host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED',
                pexpect.EOF,
                pexpect.TIMEOUT,
            ], timeout=23)
            if match == 0:
                if password is None:
                    raise IpResolutionError('Ядро повторно запросило пароль; SSH-аутентификация не прошла.')
                child.sendline(password)
                password = None  # never retry with a password, avoid account lockouts
            elif match == 1:
                return child
            elif match == 2:
                raise IpResolutionError('SSH-ключ ядра не подтверждён; требуется безопасная проверка host key.')
            elif match == 3:
                raise IpResolutionError('SSH-аутентификация или проверка host key ядра не прошла.')
            elif match == 4:
                raise IpResolutionError('Ядро закрыло SSH-соединение.')
            else:
                raise IpResolutionError('Тайм-аут SSH-подключения к ядру.')
        raise IpResolutionError('Не удалось получить приглашение CLI ядра.')
    except Exception:
        child.close(force=True)
        raise


def resolve_client_mac(cores, ip, credentials):
    """Read-only ARP lookup on selected site's core(s); returns one full MAC.

    Raises when not found, inconsistent or ambiguous. Never guesses endpoint.
    Does not expose passwords, device CLI output or host lists in exceptions.
    """
    sought_ip = normalize_ipv4(ip)
    results = set()
    confirmed = 0
    failures = 0
    for core in cores:
        site = str(core.get('site', '')).upper()
        credential = credentials.get(site) or {}
        if not credential:
            failures += 1
            continue
        child = None
        try:
            child = _connect(core, credential.get('user'), credential.get('password'))
            # Session-scoped pagination setting, not a persistent configuration action.
            _exchange(child, 'terminal length 0', timeout=8)
            commands = [
                'show ip arp ' + sought_ip,
                'show ip arp | include ' + sought_ip,
            ]
            if str(core.get('vendor', '')).strip().lower() == 'nxos':
                commands.append('show ip arp vrf all | include ' + sought_ip)
            for cmd in commands:
                output = _exchange(child, cmd, timeout=24)
                found = parse_ip_arp(output, sought_ip)
                if found:
                    results.update(found)
                    break
            confirmed += 1
        except IpResolutionError:
            failures += 1
        except Exception:
            # Never expose raw SSH transcripts, passwords or private CLI errors.
            failures += 1
        finally:
            if child is not None:
                try:
                    child.sendline('exit')
                    child.close(force=True)
                except Exception:
                    pass

    if failures:
        raise IpResolutionError('Не удалось проверить ARP на всех ядрах выбранной площадки (SSH/CLI). Результат не подтверждён.')
    if confirmed == 0:
        raise IpResolutionError('Нет доступных ядер для поиска IPv4.')
    if not results:
        raise IpResolutionError('IP не обнаружен в ARP-таблице ядра. Проверь площадку, VRF и актуальность ARP.')
    if len(results) != 1:
        raise IpResolutionError('Для IP найдено несколько MAC в ARP. Выбери MAC вручную; автоматический выбор небезопасен.')
    return next(iter(results))
