#!/usr/bin/env python3

import portsec_profile_pin
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pexpect

ROOT = Path('/opt/portsec')
SCRIPTS = ROOT / 'ansible/scripts'
PRECHECK_ADAPTER = SCRIPTS / 'port_action_cli.py'
CISCO_PROBE = SCRIPTS / 'cisco_portsec_probe.py'

PROMPT = r"(?m)^[^\r\n]+[>#]\s*$"
CISCO_PORT = re.compile(
    r'^(?:(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|'
    r'Eth|Ethernet|Po|Port-channel)\d+(?:/\d+){0,2})$',
    re.IGNORECASE,
)
CISCO_SECURE_LINE = re.compile(
    r'^\s*(\d+)\s+([0-9a-f]{4}(?:\.[0-9a-f]{4}){2})\s+'
    r'(\S+)\s+(\S+)(?:\s+.*)?$',
    re.IGNORECASE,
)
CISCO_STICKY_CONFIG = re.compile(
    r'^switchport port-security mac-address sticky\s+'
    r'([0-9a-f]{4}(?:\.[0-9a-f]{4}){2})'
    r'(?:\s+vlan\s+(voice|access|\d+))?$',
    re.IGNORECASE,
)
CLI_ERROR_PATTERN = re.compile(
    r'(?im)^\s*(?:%\s*)?(?:invalid input|incomplete command|'
    r'ambiguous command|unknown command|authorization failed|'
    r'permission denied|error:)'
)
SAVE_SUCCESS_PATTERN = re.compile(
    r'(?im)^\s*\[OK\]\s*$|configuration saved|copy complete'
)


def save_result(path, data):
    temporary = str(path) + '.tmp'
    with open(temporary, 'w', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def mac_key(value):
    return re.sub(r'[^0-9a-f]', '', str(value).lower())


def format_mac(compact_mac):
    return '{}.{}.{}'.format(
        compact_mac[0:4], compact_mac[4:8], compact_mac[8:12]
    )


def normalize_cisco_port(value):
    text = str(value).strip()
    replacements = (
        (r'^FastEthernet', 'Fa'),
        (r'^GigabitEthernet', 'Gi'),
        (r'^TenGigabitEthernet', 'Te'),
        (r'^Port-channel', 'Po'),
        (r'^Ethernet', 'Eth'),
    )
    for pattern, replacement in replacements:
        text = re.sub(pattern, replacement, text, flags=re.IGNORECASE)
    return text


def clean_lines(text, command):
    text = (text or '').replace('\r', '')
    lines = [line.rstrip() for line in text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].strip() == command:
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def load_json(path):
    with open(path, 'r', encoding='utf-8') as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise RuntimeError('Адаптер вернул JSON неправильного типа.')
    return value


def run_adapter(command, password, output_path, timeout):
    completed = subprocess.run(
        command,
        input=password + '\n',
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if not Path(output_path).is_file():
        raise RuntimeError(
            'Адаптер не создал результат. rc={}; stderr={!r}'.format(
                completed.returncode,
                completed.stderr[-1400:],
            )
        )
    result = load_json(output_path)
    if completed.returncode != 0 or not result.get('ok', False):
        raise RuntimeError(
            result.get('error')
            or 'Адаптер завершился с кодом {}'.format(completed.returncode)
        )
    return result


def run_command(child, command, timeout):
    child.sendline(command)
    state = child.expect(
        [
            PROMPT,
            r'(?i)permission denied',
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=timeout,
    )
    if state != 0:
        tail = (child.before or '')[-2000:]
        raise RuntimeError(
            'Команда {!r} не вернула приглашение Cisco; '
            'состояние {}; вывод: {!r}'.format(command, state, tail)
        )
    lines = clean_lines(child.before, command)
    diagnostic = '\n'.join(lines)
    if CLI_ERROR_PATTERN.search(diagnostic):
        raise RuntimeError(
            'Cisco IOS отклонил команду {!r}: {!r}'.format(
                command,
                diagnostic[-1400:],
            )
        )
    return lines


def connect_cisco(args, password):
    ssh_arguments = [
        '-tt',
        '-o', 'ConnectTimeout=8',
        '-o', 'KexAlgorithms=+diffie-hellman-group1-sha1',
        '-o', 'HostKeyAlgorithms=+ssh-rsa',
        '-o', 'Ciphers=+aes128-cbc',
        '-o', 'PreferredAuthentications=password,keyboard-interactive',
        '-o', 'PubkeyAuthentication=no',
        '-o', 'StrictHostKeyChecking=no',
        '-o', 'UserKnownHostsFile=/dev/null',
        '-o', 'LogLevel=ERROR',
        '{}@{}'.format(args.user, args.host),
    ]
    child = portsec_profile_pin.spawn(pexpect,
        '/usr/bin/ssh',
        ssh_arguments,
        encoding='utf-8',
        codec_errors='replace',
        timeout=60,
    )
    child.delaybeforesend = 0.05
    login_state = child.expect(
        [
            r'(?i)password:\s*',
            r'(?i)permission denied',
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=20,
    )
    if login_state != 0:
        tail = (child.before or '')[-1200:]
        child.close(force=True)
        raise RuntimeError(
            'SSH не запросил пароль Cisco; состояние {}; вывод: {!r}'.format(
                login_state,
                tail,
            )
        )
    child.sendline(password)
    authentication_state = child.expect(
        [
            PROMPT,
            r'(?i)permission denied',
            r'(?i)password:\s*',
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=30,
    )
    if authentication_state != 0:
        tail = (child.before or '')[-1200:]
        child.close(force=True)
        raise RuntimeError(
            'После пароля не получено приглашение Cisco; '
            'состояние {}; вывод: {!r}'.format(
                authentication_state,
                tail,
            )
        )
    return child


def parse_secure_entries(lines):
    entries = []
    for line in lines:
        match = CISCO_SECURE_LINE.match(str(line))
        if not match:
            continue
        vlan, mac, secure_type, port = match.groups()
        compact = mac_key(mac)
        if len(compact) != 12:
            continue
        entries.append(
            {
                'vlan': str(vlan),
                'mac': format_mac(compact),
                'entry_type': str(secure_type).strip().lower(),
                'port': normalize_cisco_port(port),
                'raw': str(line),
            }
        )
    return entries


def parse_switchport_vlans(lines):
    access_vlan = None
    voice_vlan = None
    for line in lines:
        access_match = re.match(
            r'^\s*Access Mode VLAN:\s*(\d+)',
            str(line),
            re.IGNORECASE,
        )
        if access_match:
            access_vlan = access_match.group(1)
        voice_match = re.match(
            r'^\s*Voice VLAN:\s*(\d+)',
            str(line),
            re.IGNORECASE,
        )
        if voice_match:
            voice_vlan = voice_match.group(1)
    return access_vlan, voice_vlan


def matching_config_lines(lines, compact_mac, vlan, access_vlan, voice_vlan):
    matches = []
    for raw_line in lines:
        line = str(raw_line).strip()
        match = CISCO_STICKY_CONFIG.match(line)
        if not match:
            continue
        config_mac, selector = match.groups()
        if mac_key(config_mac) != compact_mac:
            continue
        if selector is None or str(selector).lower() == 'access':
            resolved_vlan = access_vlan
        elif str(selector).lower() == 'voice':
            resolved_vlan = voice_vlan
        else:
            resolved_vlan = str(selector)
        if str(resolved_vlan) == str(vlan):
            matches.append(line)
    return matches


def target_secure_entries(entries, compact_mac, vlan, port):
    normalized_port = normalize_cisco_port(port).lower()
    return [
        entry
        for entry in entries
        if mac_key(entry.get('mac', '')) == compact_mac
        and str(entry.get('vlan', '')) == str(vlan)
        and normalize_cisco_port(entry.get('port', '')).lower()
        == normalized_port
        and str(entry.get('entry_type', '')).lower() == 'securesticky'
    ]


def verify_absent(commands, args, compact_mac):
    address_command = 'show port-security interface {} address'.format(
        args.port
    )
    running_command = 'show running-config interface {}'.format(args.port)
    switchport_command = 'show interfaces {} switchport'.format(args.port)
    secure_entries = parse_secure_entries(
        commands.get(address_command) or []
    )
    access_vlan, voice_vlan = parse_switchport_vlans(
        commands.get(switchport_command) or []
    )
    config_matches = matching_config_lines(
        commands.get(running_command) or [],
        compact_mac,
        str(args.vlan),
        access_vlan,
        voice_vlan,
    )
    secure_matches = target_secure_entries(
        secure_entries,
        compact_mac,
        str(args.vlan),
        args.port,
    )
    return secure_entries, secure_matches, config_matches


def cisco_field(lines, name):
    text = '\n'.join(str(line) for line in (lines or []))
    match = re.search(
        r'(?im)^\s*{}\s*:\s*(.+?)\s*$'.format(re.escape(name)),
        text,
    )
    return match.group(1).strip() if match else ''


def sticky_entries_on_port(lines, port):
    normalized_port = normalize_cisco_port(port).lower()
    return [
        entry
        for entry in parse_secure_entries(lines)
        if str(entry.get('entry_type', '')).lower() == 'securesticky'
        and normalize_cisco_port(entry.get('port', '')).lower()
        == normalized_port
    ]


def sticky_config_mac_keys(lines):
    values = set()
    for raw_line in lines or []:
        line = str(raw_line).strip()
        match = CISCO_STICKY_CONFIG.fullmatch(line)
        if match:
            values.add(mac_key(match.group(1)))
    return values


def confirmed_sticky_entries(address_lines, running_lines, port):
    entries = sticky_entries_on_port(address_lines, port)
    config_macs = sticky_config_mac_keys(running_lines)
    confirmed = [
        entry
        for entry in entries
        if mac_key(entry.get('mac', '')) in config_macs
    ]
    return entries, confirmed


def entry_identity(entry):
    return (
        mac_key(entry.get('mac', '')),
        str(entry.get('vlan', '')),
    )


def relearn_sticky(args, password, result):
    normalized_port = normalize_cisco_port(args.port)
    if re.match(r'^(?:Po|Port-channel)', normalized_port, re.IGNORECASE):
        raise ValueError(
            'Переобучение sticky разрешено только для физического Cisco-порта.'
        )

    clear_command = 'clear port-security sticky interface {}'.format(args.port)

    with tempfile.TemporaryDirectory(
        prefix='portsec-cisco-relearn-execute-'
    ) as temporary_directory:
        temporary = Path(temporary_directory)
        precheck_output = temporary / 'precheck.json'
        final_probe_output = temporary / 'final-probe.json'

        precheck_command = [
            sys.executable,
            str(PRECHECK_ADAPTER),
            '--vendor', 'cisco',
            '--action', 'relearn_sticky',
            '--name', args.name,
            '--host', args.host,
            '--user', args.user,
            '--port', args.port,
            '--mac', args.mac,
            '--vlan', str(args.vlan),
            '--device-count', str(max(0, args.device_count)),
            '--output', str(precheck_output),
        ]
        if args.protected:
            precheck_command.append('--protected')

        precheck = run_adapter(
            precheck_command,
            password,
            precheck_output,
            timeout=480,
        )
        if not precheck.get('ready', False):
            raise RuntimeError('Повторный sticky relearn-precheck не вернул READY.')
        if precheck.get('planned_clear_command') != clear_command:
            raise RuntimeError('План clear из precheck не совпал с исполнителем.')

        before_entries = list(precheck.get('sticky_before') or [])
        sticky_config_before = [
            str(line).strip()
            for line in (precheck.get('sticky_config_before') or [])
            if CISCO_STICKY_CONFIG.fullmatch(str(line).strip())
        ]
        if not before_entries:
            raise RuntimeError('Precheck не вернул исходные SecureSticky-записи порта.')
        if not sticky_config_before:
            raise RuntimeError('Precheck не вернул исходные sticky-строки для rollback.')

        bounce_required = bool(precheck.get('bounce_required', False))
        expected_bounce = [
            'configure terminal',
            'interface {}'.format(args.port),
            'shutdown',
            'no shutdown',
            'end',
        ] if bounce_required else []
        if list(precheck.get('planned_bounce_commands') or []) != expected_bounce:
            raise RuntimeError('План bounce из precheck не совпал с исполнителем.')

        result['precheck'] = precheck
        result['sticky_before'] = before_entries
        result['sticky_config_before'] = sticky_config_before
        result['planned_command'] = clear_command
        result['bounce_required'] = bounce_required
        result['port_bounced'] = False
        result['rollback_attempted'] = False
        result['rollback_ok'] = False
        result['save_required'] = True
        result['status'] = 'PRECHECK_OK'

        child = connect_cisco(args, password)
        try:
            result['commands']['terminal length 0'] = run_command(
                child, 'terminal length 0', timeout=20
            )
            privilege_lines = run_command(child, 'show privilege', timeout=20)
            result['commands']['show privilege'] = privilege_lines
            privilege_text = '\n'.join(privilege_lines)
            privilege_match = re.search(
                r'Current privilege level is\s+(\d+)',
                privilege_text,
                re.IGNORECASE,
            )
            if not privilege_match or int(privilege_match.group(1)) != 15:
                raise RuntimeError('Для выполнения требуется Cisco privilege level 15.')

            result['commands'][clear_command] = run_command(
                child, clear_command, timeout=45
            )
            result['changed'] = True
            result['sticky_cleared'] = True
            result['status'] = 'CLEARED_RELEARN_PENDING'

            if bounce_required:
                for command in expected_bounce:
                    result['commands'][command] = run_command(child, command, timeout=45)
                result['port_bounced'] = True
                result['status'] = 'PORT_BOUNCED_RELEARN_PENDING'

            address_command = 'show port-security interface {} address'.format(args.port)
            running_command = 'show running-config interface {}'.format(args.port)
            portsec_command = 'show port-security interface {}'.format(args.port)

            after_entries = []
            confirmed_entries = []
            final_status_before_save = ''
            for attempt in range(8):
                if attempt:
                    time.sleep(3)
                address_lines = run_command(child, address_command, timeout=90)
                running_lines = run_command(child, running_command, timeout=90)
                portsec_lines = run_command(child, portsec_command, timeout=90)
                result['commands'][address_command] = address_lines
                result['commands'][running_command] = running_lines
                result['commands'][portsec_command] = portsec_lines
                after_entries, confirmed_entries = confirmed_sticky_entries(
                    address_lines, running_lines, args.port
                )
                final_status_before_save = cisco_field(portsec_lines, 'Port Status')
                if confirmed_entries and final_status_before_save.lower() in {'secure-up', 'secure-down'}:
                    break

            result['sticky_after_before_save'] = after_entries
            result['confirmed_after_before_save'] = confirmed_entries
            result['port_status_before_save'] = final_status_before_save

            if not confirmed_entries or final_status_before_save.lower() == 'secure-shutdown':
                result['rollback_attempted'] = True
                rollback_error = None
                try:
                    rollback_commands = [
                        'configure terminal',
                        'interface {}'.format(args.port),
                    ] + sticky_config_before + ['end']
                    for command in rollback_commands:
                        key = 'rollback: {}'.format(command)
                        result['commands'][key] = run_command(child, command, timeout=45)
                    result['rollback_ok'] = True
                except Exception as error:
                    rollback_error = str(error)
                    result['rollback_error'] = rollback_error

                if rollback_error:
                    raise RuntimeError(
                        'Переобучение не завершилось и автоматический rollback '
                        'исходных sticky-строк не удался: {}. write memory НЕ '
                        'выполнен.'.format(rollback_error)
                    )
                raise RuntimeError(
                    'Переобучение не завершилось за 21 секунду: новый '
                    'подтверждённый SecureSticky не появился либо порт остался '
                    'Secure-shutdown. Исходные sticky-строки восстановлены в '
                    'running-config; write memory НЕ выполнен.'
                )

            before_ids = {entry_identity(entry) for entry in before_entries}
            after_ids = {entry_identity(entry) for entry in confirmed_entries}
            learned_ids = sorted(after_ids - before_ids)
            removed_ids = sorted(before_ids - after_ids)
            retained_ids = sorted(before_ids & after_ids)

            result['relearned_count'] = len(confirmed_entries)
            result['learned_macs'] = [
                '{} / VLAN {}'.format(format_mac(mac), vlan)
                for mac, vlan in learned_ids
            ]
            result['removed_macs'] = [
                '{} / VLAN {}'.format(format_mac(mac), vlan)
                for mac, vlan in removed_ids
            ]
            result['retained_macs'] = [
                '{} / VLAN {}'.format(format_mac(mac), vlan)
                for mac, vlan in retained_ids
            ]
            result['verified_before_save'] = True
            result['status'] = 'RELEARN_VERIFIED_NOT_SAVED'

            save_lines = run_command(child, 'write memory', timeout=180)
            result['commands']['write memory'] = save_lines
            save_text = '\n'.join(save_lines)
            if not SAVE_SUCCESS_PATTERN.search(save_text):
                raise RuntimeError(
                    'Cisco вернул приглашение без однозначного [OK] после '
                    'write memory: {!r}'.format(save_text[-1400:])
                )
            result['saved'] = True
            result['status'] = 'SAVED_POSTCHECK_PENDING'

            child.sendline('exit')
            child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=10)
            child = None
        finally:
            if child is not None and child.isalive():
                child.close(force=True)

        final_probe_command = [
            sys.executable, str(CISCO_PROBE), '--name', args.name,
            '--host', args.host, '--user', args.user, '--port', args.port,
            '--output', str(final_probe_output),
        ]
        final_probe = run_adapter(final_probe_command, password, final_probe_output, timeout=300)
        result['final_probe'] = final_probe
        final_commands = final_probe.get('commands') or {}
        final_address = final_commands.get('show port-security interface {} address'.format(args.port)) or []
        final_running = final_commands.get('show running-config interface {}'.format(args.port)) or []
        final_portsec = final_commands.get('show port-security interface {}'.format(args.port)) or []
        final_entries, final_confirmed = confirmed_sticky_entries(
            final_address, final_running, args.port
        )
        final_status = cisco_field(final_portsec, 'Port Status')
        final_running_text = '\n'.join(final_running)
        final_admin_shutdown = bool(re.search(r'(?im)^\s*shutdown\s*$', final_running_text))
        result['final_entries'] = final_entries
        result['final_confirmed_entries'] = final_confirmed
        result['final_port_status'] = final_status
        result['final_admin_shutdown'] = final_admin_shutdown
        if not final_confirmed:
            raise RuntimeError(
                'После write memory повторный probe не подтвердил ни одной '
                'SecureSticky-записи на порту.'
            )
        if final_admin_shutdown:
            raise RuntimeError('После переобучения интерфейс остался административно shutdown.')
        if final_status.lower() == 'secure-shutdown':
            raise RuntimeError('После переобучения порт снова перешёл в Secure-shutdown.')

        result['relearned_count'] = len(final_confirmed)
        result['postcheck_ok'] = True
        result['completed'] = True
        result['ok'] = True
        result['status'] = 'COMPLETED_RELEARNED'
        result['message'] = (
            'Cisco sticky очищен и переобучен. При необходимости PortSec '
            'автоматически выполнил shutdown/no shutdown; новый SecureSticky '
            'проверен до save, выполнен write memory и повторный read-only post-check.'
        )


def recover_port_security(args, password, result):
    normalized_port = normalize_cisco_port(args.port)
    if re.match(r'^(?:Po|Port-channel)', normalized_port, re.IGNORECASE):
        raise ValueError(
            'Восстановление разрешено только для физического Cisco-порта.'
        )

    expected_plan = [
        'configure terminal',
        'interface {}'.format(args.port),
        'shutdown',
        'no shutdown',
        'end',
    ]

    with tempfile.TemporaryDirectory(
        prefix='portsec-cisco-recover-execute-'
    ) as temporary_directory:
        temporary = Path(temporary_directory)
        precheck_output = temporary / 'precheck.json'
        final_probe_output = temporary / 'final-probe.json'

        precheck_command = [
            sys.executable,
            str(PRECHECK_ADAPTER),
            '--vendor', 'cisco',
            '--action', 'recover_port_security',
            '--name', args.name,
            '--host', args.host,
            '--user', args.user,
            '--port', args.port,
            '--mac', args.mac,
            '--vlan', str(args.vlan),
            '--device-count', str(max(0, args.device_count)),
            '--output', str(precheck_output),
        ]
        if args.protected:
            precheck_command.append('--protected')

        precheck = run_adapter(
            precheck_command,
            password,
            precheck_output,
            timeout=480,
        )
        if not precheck.get('ready', False):
            raise RuntimeError('Повторный recovery-precheck не вернул READY.')
        if precheck.get('planned_commands') != expected_plan:
            raise RuntimeError(
                'План recovery-precheck не совпал с исполнителем.'
            )

        result['precheck'] = precheck
        result['planned_commands'] = expected_plan
        result['save_required'] = False
        result['status'] = 'PRECHECK_OK'

        child = connect_cisco(args, password)
        try:
            result['commands']['terminal length 0'] = run_command(
                child, 'terminal length 0', timeout=20
            )
            privilege_lines = run_command(child, 'show privilege', timeout=20)
            result['commands']['show privilege'] = privilege_lines
            privilege_text = '\n'.join(privilege_lines)
            privilege_match = re.search(
                r'Current privilege level is\s+(\d+)',
                privilege_text,
                re.IGNORECASE,
            )
            if not privilege_match or int(privilege_match.group(1)) != 15:
                raise RuntimeError(
                    'Для выполнения требуется Cisco privilege level 15.'
                )

            for command in expected_plan:
                result['commands'][command] = run_command(
                    child,
                    command,
                    timeout=30,
                )
                if command == 'shutdown':
                    result['changed'] = True
                    result['status'] = 'PORT_SHUT'
                elif command == 'no shutdown':
                    result['port_bounced'] = True
                    result['status'] = 'PORT_BOUNCED'

            child.sendline('exit')
            child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=10)
        finally:
            if child.isalive():
                child.close(force=True)

        # IOS может обновить Port Status не мгновенно.
        time.sleep(2)

        final_probe_command = [
            sys.executable,
            str(CISCO_PROBE),
            '--name', args.name,
            '--host', args.host,
            '--user', args.user,
            '--port', args.port,
            '--output', str(final_probe_output),
        ]
        final_probe = run_adapter(
            final_probe_command,
            password,
            final_probe_output,
            timeout=300,
        )
        result['final_probe'] = final_probe

        commands = final_probe.get('commands') or {}
        portsec_command = 'show port-security interface {}'.format(args.port)
        running_command = 'show running-config interface {}'.format(args.port)
        final_status = cisco_field(commands.get(portsec_command), 'Port Status')
        final_violation_mode = cisco_field(
            commands.get(portsec_command), 'Violation Mode'
        )
        running_text = '\n'.join(commands.get(running_command) or [])
        admin_shutdown = bool(
            re.search(r'(?im)^\s*shutdown\s*$', running_text)
        )

        result['final_port_status'] = final_status
        result['final_violation_mode'] = final_violation_mode
        result['final_admin_shutdown'] = admin_shutdown
        result['saved'] = False
        result['verified_before_save'] = False

        if admin_shutdown:
            raise RuntimeError(
                'После recovery интерфейс остался административно shutdown.'
            )
        if final_status.lower() == 'secure-shutdown':
            raise RuntimeError(
                'Порт снова перешёл в Secure-shutdown: '
                'Port Security violation повторился после восстановления.'
            )
        if final_status.lower() not in {'secure-up', 'secure-down'}:
            raise RuntimeError(
                'Post-check вернул неожиданное Port Status: {!r}'.format(
                    final_status
                )
            )

        result['postcheck_ok'] = True
        result['completed'] = True
        result['ok'] = True
        result['status'] = (
            'COMPLETED_SECURE_UP'
            if final_status.lower() == 'secure-up'
            else 'COMPLETED_SECURE_DOWN'
        )
        result['message'] = (
            'Cisco Port Security восстановлен через shutdown/no shutdown. '
            'Конфигурация Port Security не изменялась, write memory не выполнялся; '
            'повторный read-only post-check: {}.'.format(final_status)
        )


def main():
    parser = argparse.ArgumentParser(
        description=(
            'Точечное удаление одной Cisco SecureSticky записи '
            'с проверкой до save и повторным post-check.'
        )
    )
    parser.add_argument('--vendor', required=True, choices=('cisco',))
    parser.add_argument(
        '--action',
        required=True,
        choices=('remove_sticky', 'relearn_sticky'),
    )
    parser.add_argument('--name', required=True)
    parser.add_argument('--host', required=True)
    parser.add_argument('--user', required=True)
    parser.add_argument('--port', required=True)
    parser.add_argument('--mac', required=True)
    parser.add_argument('--vlan', required=True)
    parser.add_argument('--device-count', type=int, default=0)
    parser.add_argument('--protected', action='store_true')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    portsec_profile_pin.require_write(args.host)

    result = {
        'ok': False,
        'completed': False,
        'changed': False,
        'verified_before_save': False,
        'saved': False,
        'postcheck_ok': False,
        'operation': (
            'relearn_sticky_cisco'
            if args.action == 'relearn_sticky'
            else 'remove_sticky_cisco'
        ),
        'status': 'ERROR',
        'switch': args.name,
        'host': args.host,
        'user': args.user,
        'vendor': args.vendor,
        'action': args.action,
        'port': args.port,
        'mac': args.mac,
        'vlan': str(args.vlan),
        'commands': {},
    }

    password = sys.stdin.readline().rstrip('\n')
    child = None

    try:
        compact_mac = mac_key(args.mac)
        if len(compact_mac) != 12:
            raise ValueError(
                'Для действия требуется полный MAC из 12 символов.'
            )
        if not CISCO_PORT.fullmatch(args.port):
            raise ValueError(
                'Некорректный порт Cisco: {!r}'.format(args.port)
            )
        if not str(args.vlan).isdigit():
            raise ValueError('VLAN должен быть числом.')
        vlan = int(args.vlan)
        if vlan < 1 or vlan > 4094:
            raise ValueError('VLAN должен быть в диапазоне 1–4094.')
        if args.protected:
            raise ValueError('Действие запрещено для protected-порта.')
        if not password:
            raise ValueError('Пароль не передан в stdin.')
        if not PRECHECK_ADAPTER.is_file():
            raise RuntimeError(
                'Не найден precheck-адаптер: {}'.format(PRECHECK_ADAPTER)
            )
        if not CISCO_PROBE.is_file():
            raise RuntimeError(
                'Не найден Cisco probe: {}'.format(CISCO_PROBE)
            )

        if args.action == 'relearn_sticky':
            relearn_sticky(args, password, result)
        else:
            with tempfile.TemporaryDirectory(
                prefix='portsec-cisco-sticky-execute-'
            ) as temporary_directory:
                temporary = Path(temporary_directory)
                precheck_output = temporary / 'precheck.json'
                final_probe_output = temporary / 'final-probe.json'

                precheck_command = [
                    sys.executable,
                    str(PRECHECK_ADAPTER),
                    '--vendor', 'cisco',
                    '--action', 'remove_sticky',
                    '--name', args.name,
                    '--host', args.host,
                    '--user', args.user,
                    '--port', args.port,
                    '--mac', format_mac(compact_mac),
                    '--vlan', str(vlan),
                    '--device-count', str(max(0, args.device_count)),
                    '--output', str(precheck_output),
                ]
                precheck = run_adapter(
                    precheck_command,
                    password,
                    precheck_output,
                    timeout=480,
                )
                if not precheck.get('ready', False):
                    raise RuntimeError('Повторный precheck не вернул READY.')

                config_line = str(
                    precheck.get('matched_config_line') or ''
                ).strip()
                if not CISCO_STICKY_CONFIG.fullmatch(config_line):
                    raise RuntimeError(
                        'Precheck не вернул допустимую точную sticky-строку.'
                    )
                if '\n' in config_line or '\r' in config_line:
                    raise RuntimeError('Недопустимый перевод строки в команде.')
                remove_command = 'no ' + config_line
                if precheck.get('planned_remove_command') != remove_command:
                    raise RuntimeError(
                        'План удаления precheck не совпал с исполнителем.'
                    )

                result['precheck'] = precheck
                result['matched_config_line'] = config_line
                result['planned_command'] = remove_command
                result['status'] = 'PRECHECK_OK'

                child = connect_cisco(args, password)
                result['commands']['terminal length 0'] = run_command(
                    child,
                    'terminal length 0',
                    timeout=20,
                )
                privilege_lines = run_command(
                    child,
                    'show privilege',
                    timeout=20,
                )
                result['commands']['show privilege'] = privilege_lines
                privilege_text = '\n'.join(privilege_lines)
                privilege_match = re.search(
                    r'Current privilege level is\s+(\d+)',
                    privilege_text,
                    re.IGNORECASE,
                )
                if not privilege_match or int(privilege_match.group(1)) != 15:
                    raise RuntimeError(
                        'Для выполнения требуется Cisco privilege level 15.'
                    )

                result['commands']['configure terminal'] = run_command(
                    child,
                    'configure terminal',
                    timeout=20,
                )
                interface_command = 'interface ' + args.port
                result['commands'][interface_command] = run_command(
                    child,
                    interface_command,
                    timeout=20,
                )
                result['commands'][remove_command] = run_command(
                    child,
                    remove_command,
                    timeout=30,
                )
                result['changed'] = True
                result['status'] = 'CHANGED_NOT_VERIFIED'
                result['commands']['end'] = run_command(
                    child,
                    'end',
                    timeout=20,
                )

                verify_commands = [
                    'show port-security interface {} address'.format(args.port),
                    'show running-config interface {}'.format(args.port),
                    'show interfaces {} switchport'.format(args.port),
                ]
                verify_map = {}
                for command in verify_commands:
                    lines = run_command(child, command, timeout=90)
                    result['commands'][command] = lines
                    verify_map[command] = lines

                verify_entries, secure_remaining, config_remaining = (
                    verify_absent(verify_map, args, compact_mac)
                )
                result['verification_entries'] = verify_entries
                result['verification_secure_remaining'] = secure_remaining
                result['verification_config_remaining'] = config_remaining
                if secure_remaining or config_remaining:
                    raise RuntimeError(
                        'После no-команды выбранная sticky-запись всё ещё '
                        'обнаруживается. Конфигурация не сохранена.'
                    )

                result['verified_before_save'] = True
                result['status'] = 'VERIFIED_NOT_SAVED'

                save_lines = run_command(
                    child,
                    'write memory',
                    timeout=180,
                )
                result['commands']['write memory'] = save_lines
                save_text = '\n'.join(save_lines)
                if not SAVE_SUCCESS_PATTERN.search(save_text):
                    raise RuntimeError(
                        'Cisco вернул приглашение без однозначного [OK] '
                        'после write memory: {!r}'.format(save_text[-1400:])
                    )
                result['saved'] = True
                result['status'] = 'SAVED_POSTCHECK_PENDING'

                child.sendline('exit')
                child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=10)
                child = None

                final_probe_command = [
                    sys.executable,
                    str(CISCO_PROBE),
                    '--name', args.name,
                    '--host', args.host,
                    '--user', args.user,
                    '--port', args.port,
                    '--output', str(final_probe_output),
                ]
                final_probe = run_adapter(
                    final_probe_command,
                    password,
                    final_probe_output,
                    timeout=300,
                )
                result['final_probe'] = final_probe
                final_entries, final_secure, final_config = verify_absent(
                    final_probe.get('commands') or {},
                    args,
                    compact_mac,
                )
                result['final_entries'] = final_entries
                result['final_secure_remaining'] = final_secure
                result['final_config_remaining'] = final_config
                if final_secure or final_config:
                    raise RuntimeError(
                        'После save повторный probe снова обнаружил '
                        'выбранную sticky-запись.'
                    )

                result['postcheck_ok'] = True
                result['completed'] = True
                result['ok'] = True
                result['status'] = 'COMPLETED'
                result['message'] = (
                    'Cisco SecureSticky запись удалена точной no-командой, '
                    'отсутствие проверено до save, конфигурация сохранена '
                    'и выполнен повторный read-only probe.'
                )

    except Exception as error:
        result['error'] = '{}: {}'.format(type(error).__name__, error)

    finally:
        if child is not None and child.isalive():
            child.close(force=True)
        save_result(args.output, result)

    return 0 if result['ok'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
