#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import portsec_profile_pin
import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

import pexpect

HUAWEI_PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"(?:<[^>\r\n]+>|\[[^\]\r\n]+\])"
    r"[ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)
HUAWEI_USER_PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"<[^>\r\n]+>"
    r"[ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)
HUAWEI_PHYSICAL_PORT = re.compile(
    r'^(?:(?:Eth(?:ernet)?|GE|XGE|FE)\d+/\d+/\d+)$',
    re.IGNORECASE,
)
CLI_ERROR_PATTERN = re.compile(
    r'(?im)^\s*(?:error:|unrecognized command|wrong parameter|incomplete command|too many parameters)'
)
SAVE_CONFIRM_PATTERN = re.compile(
    r'(?i)(?:continue\?\s*(?:\(y/n\)|\[y/n\])|are you sure[^\r\n]*\[y/n\])\s*:?\s*$'
)
SAVE_FILENAME_PATTERN = re.compile(r'(?i)please input the file name')
SAVE_SUCCESS_PATTERN = re.compile(
    r'(?i)(?:configuration file had been saved successfully|save the configuration successfully|configuration file[^\r\n]*saved successfully|configuration is saved successfully)'
)
MAC_PATTERN = re.compile(
    r'(?i)(?:[0-9a-f]{4}[-.:]){2}[0-9a-f]{4}|(?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2}'
)

STATE_DIR = Path('/opt/portsec/runtime/huawei-phase-state')
STATE_MAX_AGE = 3600
MAX_PORT_DEVICES = 3


def save_result(path, data):
    temporary = str(path) + '.tmp'
    with open(temporary, 'w', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def mac_key(value):
    return re.sub(r'[^0-9a-f]', '', str(value).lower())


def normalize_port_key(value):
    text = str(value or '').strip().lower()
    text = text.replace('gigabitethernet', 'ge')
    text = text.replace('xgigabitethernet', 'xge')
    text = text.replace('fastethernet', 'fe')
    text = text.replace('ethernet', 'eth')
    return text


def huawei_port_name(port):
    value = str(port or '').strip()
    patterns = (
        (r'^GE(\d+/\d+/\d+)$', 'GigabitEthernet{}'),
        (r'^XGE(\d+/\d+/\d+)$', 'XGigabitEthernet{}'),
        (r'^FE(\d+/\d+/\d+)$', 'Ethernet{}'),
        (r'^Eth(?:ernet)?(\d+/\d+/\d+)$', 'Ethernet{}'),
    )
    for pattern, template in patterns:
        match = re.match(pattern, value, re.IGNORECASE)
        if match:
            return template.format(match.group(1))
    raise ValueError('Неподдерживаемый физический порт Huawei: {!r}'.format(port))


def clean_lines(text, command):
    text = str(text or '').replace('\r', '')
    lines = [line.rstrip() for line in text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].strip().lower() == str(command).strip().lower():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def connect_huawei(args, password):
    ssh_arguments = [
        '-tt',
        '-o', 'ConnectTimeout=8',
        '-o', 'KexAlgorithms=+diffie-hellman-group14-sha1',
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
        encoding='utf-8', codec_errors='replace', timeout=30,
    )
    child.delaybeforesend = 0.05
    state = child.expect(
        [r'(?i)password:\s*', r'(?i)permission denied', pexpect.EOF, pexpect.TIMEOUT],
        timeout=20,
    )
    if state != 0:
        tail = str(child.before or '')[-1200:]
        child.close(force=True)
        raise RuntimeError(
            'SSH не запросил пароль Huawei; состояние {}; вывод: {!r}'.format(state, tail)
        )
    child.sendline(password)
    state = child.expect(
        [HUAWEI_USER_PROMPT, r'(?i)permission denied', r'(?i)password:\s*', pexpect.EOF, pexpect.TIMEOUT],
        timeout=25,
    )
    if state != 0:
        tail = str(child.before or '')[-1200:]
        child.close(force=True)
        raise RuntimeError(
            'После пароля не получен Huawei user-view <...>; состояние {}; вывод: {!r}'.format(state, tail)
        )
    return child


def run_command(child, command, timeout=60):
    child.sendline(command)
    state = child.expect(
        [HUAWEI_PROMPT, r'(?i)permission denied', pexpect.EOF, pexpect.TIMEOUT],
        timeout=timeout,
    )
    if state != 0:
        tail = str(child.before or '')[-1800:]
        raise RuntimeError(
            'Команда {!r} не вернула приглашение; состояние {}; вывод: {!r}'.format(
                command, state, tail
            )
        )
    lines = clean_lines(child.before, command)
    diagnostic = '\n'.join(lines)
    if CLI_ERROR_PATTERN.search(diagnostic):
        raise RuntimeError(
            'Huawei VRP отклонил команду {!r}: {!r}'.format(command, diagnostic[-1600:])
        )
    return lines


def save_configuration(child):
    child.sendline('save')
    transcript = []
    confirmed = False
    saw_success = False
    for _ in range(12):
        state = child.expect(
            [
                SAVE_CONFIRM_PATTERN,
                SAVE_FILENAME_PATTERN,
                SAVE_SUCCESS_PATTERN,
                HUAWEI_USER_PROMPT,
                r'(?i)permission denied',
                pexpect.EOF,
                pexpect.TIMEOUT,
            ],
            timeout=180,
        )
        transcript.append(str(child.before or ''))
        if state <= 3:
            transcript.append(str(child.after or ''))
        combined = ''.join(transcript)
        if state == 0:
            if confirmed:
                raise RuntimeError('Huawei повторно запросил подтверждение save.')
            child.sendline('y')
            confirmed = True
            continue
        if state == 1:
            raise RuntimeError(
                'Команда save запросила имя файла. Автоматический выбор имени запрещён.'
            )
        if state == 2:
            saw_success = True
            continue
        if state == 3:
            if saw_success or SAVE_SUCCESS_PATTERN.search(combined):
                return clean_lines(combined, 'save')
            raise RuntimeError(
                'Huawei вернул user-view без подтверждения успешного save: {!r}'.format(
                    combined[-1600:]
                )
            )
        if state == 4:
            raise RuntimeError('Permission denied во время save.')
        if state == 5:
            if saw_success or SAVE_SUCCESS_PATTERN.search(combined):
                return clean_lines(combined, 'save')
            raise RuntimeError('SSH-сессия закрылась во время save.')
        raise RuntimeError('Тайм-аут сохранения Huawei: {!r}'.format(combined[-1600:]))
    raise RuntimeError('Не удалось завершить Huawei save однозначно.')


def validate_config(lines):
    text = '\n'.join(lines or [])
    if re.search(r'(?im)^\s*port\s+link-type\s+trunk\s*$', text):
        raise ValueError('Huawei PHASE запрещён для trunk-порта.')
    if re.search(r'(?im)^\s*shutdown\s*$', text):
        raise ValueError('Huawei PHASE запрещён для административно shutdown-порта.')
    if not re.search(r'(?im)^\s*port-security\s+enable\s*$', text):
        raise ValueError('На Huawei-порту не найден port-security enable.')
    if not re.search(r'(?im)^\s*port-security\s+mac-address\s+sticky\s*$', text):
        raise ValueError('На Huawei-порту не найден port-security mac-address sticky.')


def sticky_macs(lines):
    values = []
    seen = set()
    for line in lines or []:
        for match in MAC_PATTERN.finditer(str(line)):
            compact = mac_key(match.group(0))
            if len(compact) == 12 and compact not in seen:
                seen.add(compact)
                values.append(compact)
    return values


def state_identity(args):
    raw = '|'.join([
        str(args.host).strip().lower(),
        normalize_port_key(args.port),
        mac_key(args.mac),
        str(args.vlan).strip().lower(),
    ])
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def state_path(args):
    return STATE_DIR / (state_identity(args) + '.json')


def write_phase_state(args, display_port):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(STATE_DIR), 0o700)
    except OSError:
        pass
    path = state_path(args)
    payload = {
        'switch': args.name,
        'host': args.host,
        'user': args.user,
        'port': args.port,
        'display_port': display_port,
        'mac': args.mac,
        'vlan': str(args.vlan),
        'created_at': int(time.time()),
        'phase1_completed': True,
    }
    temporary = str(path) + '.tmp'
    with open(temporary, 'w', encoding='utf-8') as stream:
        json.dump(payload, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    os.chmod(temporary, 0o600)
    os.replace(temporary, str(path))
    return path


def read_phase_state(args):
    path = state_path(args)
    if not path.is_file():
        raise ValueError('PHASE 2 недоступен: сначала успешно выполни PHASE 1 для этой записи.')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except Exception as error:
        raise RuntimeError('Не удалось прочитать состояние PHASE 1: {}'.format(error))
    created_at = int(data.get('created_at', 0) or 0)
    if created_at <= 0 or time.time() - created_at > STATE_MAX_AGE:
        try:
            path.unlink()
        except OSError:
            pass
        raise ValueError('Состояние PHASE 1 устарело. Выполни PHASE 1 повторно.')
    if not bool(data.get('phase1_completed', False)):
        raise ValueError('PHASE 1 не подтверждён для этой записи.')
    return path, data


def remove_phase_state(args):
    try:
        state_path(args).unlink()
    except FileNotFoundError:
        pass


def result_template(args):
    return {
        'ok': False,
        'ready': False,
        'completed': False,
        'changed': False,
        'saved': False,
        'save_required': True,
        'postcheck_ok': False,
        'verified_before_save': False,
        'phase1_completed': False,
        'state_uncertain': False,
        'port_bounced': False,
        'relocked': False,
        'operation': args.action,
        'status': 'ERROR',
        'switch': args.name,
        'host': args.host,
        'user': args.user,
        'vendor': 'huawei',
        'action': args.action,
        'port': args.port,
        'mac': args.mac,
        'vlan': str(args.vlan),
        'commands': {},
        'stages': {
            'PRECHECK': {'status': 'PENDING', 'note': ''},
            'CHANGE': {'status': 'PENDING', 'note': ''},
            'SAVE': {'status': 'PENDING', 'note': ''},
            'VERIFY': {'status': 'PENDING', 'note': ''},
        },
    }


def stage(result, name, status, note=''):
    result['stages'][name] = {'status': status, 'note': note}


def inspect_port(child, display_port, result):
    result['commands']['system-view'] = run_command(child, 'system-view', timeout=15)
    config_command = 'display current-configuration interface ' + display_port
    config_lines = run_command(child, config_command, timeout=45)
    result['commands'][config_command] = config_lines
    validate_config(config_lines)
    sticky_command = 'display mac-address sticky ' + display_port
    sticky_lines = run_command(child, sticky_command, timeout=60)
    result['commands'][sticky_command] = sticky_lines
    return sticky_command, sticky_lines


def phase1(args, password, result):
    child = None
    display_port = huawei_port_name(args.port)
    try:
        child = connect_huawei(args, password)
        sticky_command, before_lines = inspect_port(child, display_port, result)
        result['before_snapshot'] = {
            'sticky_command': sticky_command,
            'sticky_macs': sticky_macs(before_lines),
        }
        stage(result, 'PRECHECK', 'OK', 'Физический access-порт и sticky-конфигурация подтверждены.')
        if args.precheck_only:
            result['ready'] = True
            result['ok'] = True
            result['status'] = 'READY'
            result['message'] = 'Huawei PHASE 1 готов: очистка sticky без save.'
            return

        clear_command = 'undo mac-address sticky ' + display_port
        result['commands'][clear_command] = run_command(child, clear_command, timeout=45)
        result['changed'] = True
        stage(result, 'CHANGE', 'OK', 'Sticky физического порта очищены; save не выполнялся.')

        after_lines = run_command(child, sticky_command, timeout=60)
        result['commands'][sticky_command + ' [after]'] = after_lines
        remaining = sticky_macs(after_lines)
        result['after_snapshot'] = {
            'sticky_command': sticky_command,
            'sticky_macs': remaining,
        }
        if remaining:
            stage(result, 'VERIFY', 'ERROR', 'После очистки на порту ещё видны sticky MAC.')
            raise RuntimeError(
                'После PHASE 1 на порту всё ещё обнаружены sticky MAC: {}'.format(', '.join(remaining))
            )
        result['postcheck_ok'] = True
        stage(result, 'VERIFY', 'OK', 'Sticky-таблица выбранного порта пуста.')
        child.sendcontrol('z')
        state = child.expect([HUAWEI_USER_PROMPT, r'(?i)permission denied', pexpect.EOF, pexpect.TIMEOUT], timeout=12)
        if state != 0:
            raise RuntimeError('Не подтверждён выход в Huawei user-view перед save.')
        result['commands']['Ctrl+Z'] = clean_lines(child.before, 'Ctrl+Z')
        result['commands']['save'] = save_configuration(child)
        result['saved'] = True
        stage(result, 'SAVE', 'OK', 'Huawei подтвердил успешный save.')
        result['verified_before_save'] = True
        result['phase1_completed'] = True
        result['completed'] = True
        result['ok'] = True
        result['status'] = 'COMPLETED'
        result['message'] = 'Сброс Huawei выполнен: undo mac-address sticky -> Ctrl+Z -> save.'
    finally:
        if child is not None and child.isalive():
            child.close(force=True)


def phase2(args, password, result):
    child = None
    display_port = huawei_port_name(args.port)
    state_file, state_data = read_phase_state(args)
    result['phase1_completed'] = True
    try:
        child = connect_huawei(args, password)
        # A new SSH session starts in user-view. Re-enter system-view only for
        # the read-only interface/sticky validation, then return to user-view
        # before save. This avoids keeping an SSH session open between clicks.
        sticky_command, before_lines = inspect_port(child, display_port, result)
        remaining = sticky_macs(before_lines)
        result['before_snapshot'] = {
            'sticky_command': sticky_command,
            'sticky_macs': remaining,
            'phase1_state_created_at': state_data.get('created_at'),
        }
        if remaining:
            stage(result, 'PRECHECK', 'ERROR', 'Sticky вернулся после PHASE 1; сохранение заблокировано.')
            raise ValueError(
                'После PHASE 1 sticky снова появился на порту. Сначала повтори PHASE 1.'
            )
        result['verified_before_save'] = True
        stage(result, 'PRECHECK', 'OK', 'PHASE 1 подтверждён; sticky на порту отсутствует.')
        if args.precheck_only:
            result['ready'] = True
            result['ok'] = True
            result['status'] = 'READY'
            result['message'] = 'Huawei PHASE 2 готов: выход в user-view и save.'
            return

        # Leave system-view in this fresh session immediately before save.
        child.sendcontrol('z')
        state = child.expect(
            [HUAWEI_USER_PROMPT, r'(?i)permission denied', pexpect.EOF, pexpect.TIMEOUT],
            timeout=12,
        )
        if state != 0:
            raise RuntimeError('PHASE 2: не подтверждён выход в Huawei user-view перед save.')
        result['commands']['Ctrl+Z'] = clean_lines(child.before, 'Ctrl+Z')
        stage(result, 'CHANGE', 'OK', 'Выход из system-view выполнен; конфигурация не менялась.')

        result['commands']['save'] = save_configuration(child)
        result['saved'] = True
        stage(result, 'SAVE', 'OK', 'Huawei подтвердил успешный save.')

        # Final read-only verification in a fresh config view.
        result['commands']['system-view [verify]'] = run_command(child, 'system-view', timeout=15)
        final_lines = run_command(child, sticky_command, timeout=60)
        result['commands'][sticky_command + ' [final]'] = final_lines
        final_remaining = sticky_macs(final_lines)
        result['after_snapshot'] = {
            'sticky_command': sticky_command,
            'sticky_macs': final_remaining,
        }
        if final_remaining:
            stage(result, 'VERIFY', 'ERROR', 'После save на порту снова видны sticky MAC.')
            raise RuntimeError(
                'После save на порту снова обнаружены sticky MAC: {}'.format(', '.join(final_remaining))
            )
        result['postcheck_ok'] = True
        stage(result, 'VERIFY', 'OK', 'После save sticky-таблица порта остаётся пустой.')

        remove_phase_state(args)
        result['completed'] = True
        result['ok'] = True
        result['status'] = 'COMPLETED'
        result['message'] = (
            'Huawei PHASE 2 выполнен: user-view подтверждён, конфигурация сохранена, '
            'финальная проверка успешна.'
        )
    except Exception:
        # Keep the phase state on any PHASE 2 failure so the operator can retry
        # SAVE without repeating the destructive PHASE 1, unless the precheck
        # explicitly found sticky again. In that case phase1 must be repeated.
        if result['stages']['PRECHECK']['status'] == 'ERROR':
            remove_phase_state(args)
        raise
    finally:
        if child is not None and child.isalive():
            child.close(force=True)


def main():
    parser = argparse.ArgumentParser(description='Huawei two-phase Port Security sticky clear/save workflow.')
    parser.add_argument('--vendor', required=True, choices=('huawei',))
    parser.add_argument('--action', required=True, choices=('huawei_phase1', 'huawei_phase2'))
    parser.add_argument('--name', required=True)
    parser.add_argument('--host', required=True)
    parser.add_argument('--user', required=True)
    parser.add_argument('--port', required=True)
    parser.add_argument('--mac', required=True)
    parser.add_argument('--vlan', required=True)
    parser.add_argument('--device-count', type=int, default=0)
    parser.add_argument('--protected', action='store_true')
    parser.add_argument('--precheck-only', action='store_true')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    portsec_profile_pin.require_write(args.host)

    result = result_template(args)
    password = sys.stdin.readline().rstrip('\r\n')
    try:
        compact_mac = mac_key(args.mac)
        if len(compact_mac) != 12:
            raise ValueError('Для Huawei PHASE требуется полный MAC из 12 символов.')
        if not HUAWEI_PHYSICAL_PORT.match(str(args.port)):
            raise ValueError('Huawei PHASE разрешён только для физического Eth/GE/XGE/FE-порта.')
        if args.device_count > MAX_PORT_DEVICES:
         raise ValueError('TOO_MANY_PORT_DEVICES')
        if args.protected:
            raise ValueError('Huawei PHASE запрещён для protected-порта.')
        if not password:
            raise ValueError('Пароль не передан в stdin.')

        if args.action == 'huawei_phase1':
            phase1(args, password, result)
        else:
            phase2(args, password, result)
    except Exception as error:
        if result['stages']['PRECHECK']['status'] == 'PENDING':
            stage(result, 'PRECHECK', 'ERROR', str(error))
        result['error'] = '{}: {}'.format(type(error).__name__, error)
        if result.get('changed', False) and not result.get('saved', False):
            result['state_uncertain'] = False
            result['status'] = 'PHASE1_COMPLETED' if result.get('phase1_completed') else 'ERROR'
        else:
            result['status'] = result.get('status') or 'ERROR'
    finally:
        save_result(args.output, result)
    return 0 if result['ok'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
