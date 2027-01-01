#!/usr/bin/env python3

import portsec_profile_pin
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pexpect

ROOT = Path('/opt/portsec')
SCRIPTS = ROOT / 'ansible/scripts'
PRECHECK_ADAPTER = SCRIPTS / 'port_action_cli.py'
EXTREME_ADAPTER = SCRIPTS / 'extreme_exos_cli.py'

PROMPT = (
    r"(?m)^\r*[^\r\n]*[>#][ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)
MAC_PATTERN = re.compile(
    r'^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$',
    re.IGNORECASE,
)
PORT_PATTERN = re.compile(r'^(?:\d+:)?\d+$')
CLI_ERROR_PATTERN = re.compile(
    r'(?im)^\s*(?:error:|unknown command|invalid input|'
    r'incomplete command|syntax error)'
)
SAVE_CONFIRM_PATTERN = re.compile(
    r'(?i)(?:do you want to save configuration[^\r\n]*'
    r'\(y\s*(?:or|/)\s*n\)|'
    r'do you want to save configuration[^\r\n]*\(y/N\)|'
    r'overwrite it\?\s*\(y/N\))\s*$'
)
SAVE_SUCCESS_PATTERN = re.compile(
    r'(?i)(?:configuration saved[^\r\n]*successfully|'
    r'saving configuration[^\r\n]*done!)'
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
    return ':'.join(
        compact_mac[index:index + 2]
        for index in range(0, 12, 2)
    )


def clean_lines(text, command):
    text = str(text or '').replace('\r', '')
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
                completed.stderr[-1600:],
            )
        )
    result = load_json(output_path)
    if completed.returncode != 0 or not result.get('ok', False):
        raise RuntimeError(
            result.get('error')
            or 'Адаптер завершился с кодом {}'.format(completed.returncode)
        )
    return result


def parse_fdb(lines):
    entries = []
    for line in lines:
        parts = str(line).split()
        if len(parts) < 5 or not MAC_PATTERN.match(parts[0]):
            continue

        vlan_match = re.match(r'^(.*)\((\d+)\)$', parts[1])
        if not vlan_match:
            continue

        port = parts[-1]
        if not PORT_PATTERN.match(port):
            continue

        flags = ''.join(parts[3:-1])
        flags_lower = flags.lower()
        entries.append(
            {
                'mac': parts[0].lower(),
                'vlan_name': vlan_match.group(1),
                'vlan': vlan_match.group(2),
                'flags': flags,
                'is_blackhole': 'b' in flags_lower,
                'is_lockdown': 'l' in flags_lower,
                'is_static': 's' in flags_lower,
                'is_permanent': 'p' in flags_lower,
                'port': port,
                'raw': str(line),
            }
        )
    return entries


def target_lockdown(entries, compact_mac, vlan, port):
    return [
        entry
        for entry in entries
        if mac_key(entry.get('mac', '')) == compact_mac
        and str(entry.get('vlan', '')) == str(vlan)
        and str(entry.get('port', '')).lower() == str(port).lower()
        and entry.get('is_lockdown', False)
        and entry.get('is_static', False)
        and entry.get('is_permanent', False)
        and not entry.get('is_blackhole', False)
    ]


def lockdown_identity(entry):
    return (
        mac_key(entry.get('mac', '')),
        str(entry.get('vlan', '')),
        str(entry.get('port', '')).lower(),
    )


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
        tail = str(child.before or '')[-2000:]
        raise RuntimeError(
            'Команда {!r} не вернула приглашение; '
            'состояние {}; вывод: {!r}'.format(
                command,
                state,
                tail,
            )
        )

    lines = clean_lines(child.before, command)
    diagnostic = '\n'.join(lines)
    if CLI_ERROR_PATTERN.search(diagnostic):
        raise RuntimeError(
            'ExtremeXOS отклонил команду {!r}: {!r}'.format(
                command,
                diagnostic[-1600:],
            )
        )
    return lines


def save_configuration(child):
    child.sendline('save configuration')
    transcript = []
    confirmed = False
    saved = False

    for _ in range(12):
        state = child.expect(
            [
                SAVE_CONFIRM_PATTERN,
                SAVE_SUCCESS_PATTERN,
                PROMPT,
                r'(?i)permission denied',
                pexpect.EOF,
                pexpect.TIMEOUT,
            ],
            timeout=240,
        )

        transcript.append(str(child.before or ''))
        if state <= 2:
            transcript.append(str(child.after or ''))
        combined = ''.join(transcript)

        if state == 0:
            if confirmed:
                raise RuntimeError(
                    'Extreme повторно запросил подтверждение save.'
                )
            child.sendline('y')
            confirmed = True
            continue

        if state == 1:
            saved = True
            continue

        if state == 2:
            if saved or SAVE_SUCCESS_PATTERN.search(combined):
                return clean_lines(combined, 'save configuration')
            raise RuntimeError(
                'Extreme вернул приглашение без подтверждения '
                'успешного сохранения: {!r}'.format(
                    combined[-1800:]
                )
            )

        if state == 3:
            raise RuntimeError('Permission denied во время save.')
        if state == 4:
            raise RuntimeError('SSH-сессия закрылась во время save.')
        raise RuntimeError(
            'Тайм-аут сохранения Extreme: {!r}'.format(
                combined[-1800:]
            )
        )

    raise RuntimeError('Не удалось завершить save однозначно.')


def connect_extreme(args, password):
    ssh_arguments = [
        '-tt',
        '-o', 'ConnectTimeout=8',
        '-o', 'HostKeyAlgorithms=+ssh-rsa',
        '-o', 'PreferredAuthentications=password,keyboard-interactive',
        '-o', 'PubkeyAuthentication=no',
        '-o', 'StrictHostKeyChecking=no',
        '-o', 'UserKnownHostsFile=/dev/null',
        '-o', 'LogLevel=ERROR',
        '{}@{}'.format(args.user, args.host),
    ]
    child = portsec_profile_pin.spawn(pexpect,
        os.environ.get('PORTSEC_SSH_BINARY', '/usr/bin/ssh'),
        ssh_arguments,
        encoding='utf-8',
        codec_errors='replace',
        timeout=30,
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
        tail = str(child.before or '')[-1200:]
        child.close(force=True)
        raise RuntimeError(
            'SSH не запросил пароль Extreme; '
            'состояние {}; вывод: {!r}'.format(login_state, tail)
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
        timeout=25,
    )
    if authentication_state != 0:
        tail = str(child.before or '')[-1200:]
        child.close(force=True)
        raise RuntimeError(
            'После пароля не получено приглашение ExtremeXOS; '
            'состояние {}; вывод: {!r}'.format(
                authentication_state,
                tail,
            )
        )
    return child


def main():
    parser = argparse.ArgumentParser(
        description=(
            'Точечное удаление одной lockdown MAC-записи Extreme '
            'с повторной проверкой и save.'
        )
    )
    parser.add_argument('--vendor', required=True, choices=('extreme',))
    parser.add_argument('--action', required=True, choices=('remove_lockdown',))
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
        'operation': 'remove_lockdown_extreme',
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

    password = sys.stdin.readline().rstrip('\r\n')
    child = None

    try:
        compact_mac = mac_key(args.mac)
        if len(compact_mac) != 12:
            raise ValueError(
                'Для действия требуется полный MAC из 12 символов.'
            )
        if not PORT_PATTERN.match(str(args.port)):
            raise ValueError(
                'Некорректный порт Extreme: {!r}'.format(args.port)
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
        if not EXTREME_ADAPTER.is_file():
            raise RuntimeError(
                'Не найден Extreme-адаптер: {}'.format(EXTREME_ADAPTER)
            )

        formatted_mac = format_mac(compact_mac)

        with tempfile.TemporaryDirectory(
            prefix='portsec-lockdown-execute-'
        ) as temporary_directory:
            temporary = Path(temporary_directory)
            precheck_output = temporary / 'precheck.json'
            final_search_output = temporary / 'final-search.json'

            precheck_command = [
                sys.executable,
                str(PRECHECK_ADAPTER),
                '--vendor', 'extreme',
                '--action', 'remove_lockdown',
                '--name', args.name,
                '--host', args.host,
                '--user', args.user,
                '--port', args.port,
                '--mac', formatted_mac,
                '--vlan', str(vlan),
                '--device-count', str(max(0, args.device_count)),
                '--output', str(precheck_output),
            ]
            precheck = run_adapter(
                precheck_command,
                password,
                precheck_output,
                timeout=420,
            )
            if not precheck.get('ready', False):
                raise RuntimeError('Повторный precheck не вернул READY.')

            result['precheck'] = precheck
            result['status'] = 'PRECHECK_OK'

            child = connect_extreme(args, password)
            result['commands']['disable clipaging'] = run_command(
                child,
                'disable clipaging',
                timeout=15,
            )

            target_command = 'show fdb ' + formatted_mac
            before_target_lines = run_command(
                child,
                target_command,
                timeout=60,
            )
            result['commands'][target_command + ' [before]'] = (
                before_target_lines
            )
            before_target_entries = parse_fdb(before_target_lines)
            target_matches = target_lockdown(
                before_target_entries,
                compact_mac,
                vlan,
                args.port,
            )
            if len(target_matches) != 1:
                raise RuntimeError(
                    'Перед удалением точная lockdown-запись не найдена '
                    'либо найдена неоднозначно: {}'.format(
                        len(target_matches)
                    )
                )

            vlan_name = target_matches[0]['vlan_name']
            result['vlan_name'] = vlan_name

            port_command = 'show fdb ports ' + args.port
            before_port_lines = run_command(
                child,
                port_command,
                timeout=60,
            )
            result['commands'][port_command + ' [before]'] = before_port_lines
            before_port_entries = parse_fdb(before_port_lines)
            neighbor_lockdowns = {
                lockdown_identity(entry): entry
                for entry in before_port_entries
                if entry.get('is_lockdown', False)
                and entry.get('is_static', False)
                and entry.get('is_permanent', False)
                and not entry.get('is_blackhole', False)
                and lockdown_identity(entry)
                != lockdown_identity(target_matches[0])
            }
            result['neighbor_lockdowns_before'] = list(
                neighbor_lockdowns.values()
            )

            remove_command = 'delete fdb {} vlan {}'.format(
                formatted_mac,
                vlan_name,
            )
            result['planned_command'] = remove_command
            result['commands'][remove_command] = run_command(
                child,
                remove_command,
                timeout=30,
            )
            result['changed'] = True
            result['status'] = 'CHANGED_NOT_VERIFIED'

            after_target_lines = run_command(
                child,
                target_command,
                timeout=60,
            )
            result['commands'][target_command + ' [after]'] = (
                after_target_lines
            )
            after_target_entries = parse_fdb(after_target_lines)
            remaining_target = target_lockdown(
                after_target_entries,
                compact_mac,
                vlan,
                args.port,
            )
            if remaining_target:
                raise RuntimeError(
                    'После delete fdb точная lockdown-запись всё ещё '
                    'найдена. Конфигурация не сохранена.'
                )

            after_port_lines = run_command(
                child,
                port_command,
                timeout=60,
            )
            result['commands'][port_command + ' [after]'] = after_port_lines
            after_port_entries = parse_fdb(after_port_lines)
            after_neighbor_identities = {
                lockdown_identity(entry)
                for entry in after_port_entries
                if entry.get('is_lockdown', False)
                and entry.get('is_static', False)
                and entry.get('is_permanent', False)
                and not entry.get('is_blackhole', False)
            }
            missing_neighbors = [
                entry
                for identity, entry in neighbor_lockdowns.items()
                if identity not in after_neighbor_identities
            ]
            result['missing_neighbor_lockdowns'] = missing_neighbors
            if missing_neighbors:
                raise RuntimeError(
                    'После удаления исчезла посторонняя lockdown-запись. '
                    'Конфигурация не сохранена.'
                )

            result['verified_before_save'] = True
            result['status'] = 'VERIFIED_NOT_SAVED'

            result['commands']['save configuration'] = save_configuration(
                child
            )
            result['saved'] = True
            result['status'] = 'SAVED_POSTCHECK_PENDING'

            child.close(force=True)
            child = None

            final_search_command = [
                sys.executable,
                str(EXTREME_ADAPTER),
                '--name', args.name,
                '--host', args.host,
                '--user', args.user,
                '--mac', compact_mac,
                '--output', str(final_search_output),
            ]
            final_search = run_adapter(
                final_search_command,
                password,
                final_search_output,
                timeout=240,
            )
            result['final_search'] = final_search

            final_entries = []
            for key in ('mac_entries', 'all_mac_entries'):
                for line in final_search.get(key) or []:
                    parts = str(line).split()
                    if len(parts) == 4:
                        final_entries.append(
                            {
                                'vlan': parts[0],
                                'mac': parts[1],
                                'entry_type': parts[2].lower(),
                                'port': parts[3],
                                'raw': str(line),
                            }
                        )
            result['final_entries'] = final_entries
            final_remaining = [
                entry
                for entry in final_entries
                if mac_key(entry.get('mac', '')) == compact_mac
                and str(entry.get('vlan', '')) == str(vlan)
                and str(entry.get('port', '')).lower() == args.port.lower()
                and str(entry.get('entry_type', '')).lower() == 'lockdown'
            ]
            if final_remaining:
                raise RuntimeError(
                    'После save повторный поиск снова обнаружил '
                    'точную lockdown-запись.'
                )

            result['postcheck_ok'] = True
            result['completed'] = True
            result['ok'] = True
            result['status'] = 'COMPLETED'
            result['message'] = (
                'Lockdown MAC удалён точечно, соседние lockdown-записи '
                'сохранены, конфигурация сохранена и выполнен post-check.'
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
