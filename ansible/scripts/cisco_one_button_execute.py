#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import portsec_profile_pin
import argparse
import json
import os
import re
import sys
from pathlib import Path

from portsec_cli.cisco import CiscoSession
from portsec_cli.stages import (
    active_stage, finish_precheck_only, make_stages, mark_failure,
    set_stage, snapshot_lines, stage_status,
)

# ACTIONS-41: Cisco SSH/CLI transport is provided by portsec_cli.

PROMPT = r"(?m)^[^\r\n]+[>#]\s*$"
PAGER_PATTERN = r'(?i)--More--'
CISCO_PHYSICAL_PORT = re.compile(
    r'^(?:(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|'
    r'Eth|Ethernet)\d+(?:/\d+){0,2})$',
    re.IGNORECASE,
)
CISCO_SECURE_LINE = re.compile(
    r'^\s*(\d+)\s+([0-9a-f]{4}(?:\.[0-9a-f]{4}){2})\s+'
    r'(\S+)\s+(\S+)(?:\s+.*)?$',
    re.IGNORECASE,
)
VIOLATION_MAC_PORT = re.compile(
    r'(?i)\bMAC\s+(?:address\s+)?'
    r'([0-9a-f]{4}(?:[.:-]?[0-9a-f]{4}){2}|'
    r'[0-9a-f]{2}(?::[0-9a-f]{2}){5})'
    r'\s+on\s+port\s+'
    r'((?:FastEthernet|GigabitEthernet|TenGigabitEthernet|'
    r'Ethernet|Fa|Gi|Te|Eth)\d+(?:/\d+){0,2})\b',
    re.IGNORECASE,
)
CLI_ERROR_PATTERN = re.compile(
    r'(?im)^\s*(?:%\s*)?(?:invalid input|incomplete command|ambiguous command|'
    r'unknown command|authorization failed|permission denied|error:)'
)
SAVE_SUCCESS_PATTERN = re.compile(
    r'(?im)^\s*\[OK\]\s*$|configuration saved|copy complete|'
    r'building configuration\.\.\.\s*\[OK\]'
)


def save_result(path, data):
    path = Path(path)
    temporary = Path(str(path) + '.tmp')
    with temporary.open('w', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    os.chmod(str(temporary), 0o600)
    os.replace(str(temporary), str(path))


def mac_key(value):
    return re.sub(r'[^0-9a-f]', '', str(value).lower())


def format_mac(compact):
    return '{}.{}.{}'.format(compact[0:4], compact[4:8], compact[8:12])


def normalize_port(value):
    text = str(value).strip()
    replacements = (
        (r'^FastEthernet', 'Fa'),
        (r'^GigabitEthernet', 'Gi'),
        (r'^TenGigabitEthernet', 'Te'),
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


def run_command(session, command, timeout=30):
    return session.run(command, timeout=timeout)


def connect_cisco(args, password):
    return CiscoSession.connect(
        host=args.host,
        user=args.user,
        password=password,
    )

def parse_secure_entries(lines):
    entries = []
    for raw in lines:
        match = CISCO_SECURE_LINE.match(str(raw))
        if not match:
            continue
        vlan, mac, secure_type, port = match.groups()
        compact = mac_key(mac)
        if len(compact) != 12:
            continue
        entries.append({
            'vlan': str(vlan),
            'mac': format_mac(compact),
            'entry_type': str(secure_type).strip().lower(),
            'port': normalize_port(port),
            'raw': str(raw),
        })
    return entries


def parse_violation_log(lines, compact_mac):
    records = []
    values = [str(line) for line in (lines or [])]
    for index, line in enumerate(values):
        if not re.search(r'%PORT_SECURITY-\d+-PSECURE_VIOLATION:', line, re.I):
            continue
        fragment = [line]
        for follow in values[index + 1:index + 3]:
            if re.search(r'%[A-Z_]+-\d+-[A-Z_]+:', follow, re.I):
                break
            fragment.append(follow)
        match = VIOLATION_MAC_PORT.search(' '.join(fragment))
        if not match:
            continue
        full_mac = mac_key(match.group(1))
        if len(full_mac) != 12 or full_mac != compact_mac:
            continue
        records.append({
            'mac': format_mac(full_mac),
            'port': normalize_port(match.group(2)),
            'raw': ' '.join(fragment),
        })
    return records


def validate_interface_state(running_lines, switchport_lines):
    running_text = '\n'.join(line.strip() for line in running_lines)
    if re.search(r'(?im)^\s*shutdown\s*$', running_text):
        raise RuntimeError('Cisco PORT SECURITY запрещён для admin-shutdown порта.')
    if re.search(r'(?im)^\s*switchport mode trunk\s*$', running_text):
        raise RuntimeError('Cisco PORT SECURITY запрещён для trunk-порта.')
    if 'switchport port-security' not in running_text.lower():
        raise RuntimeError('На интерфейсе не обнаружен switchport port-security.')
    if 'switchport port-security mac-address sticky' not in running_text.lower():
        raise RuntimeError('На интерфейсе не обнаружена sticky Port Security конфигурация.')

    switchport_text = '\n'.join(switchport_lines).lower()
    if re.search(r'(?im)^\s*(?:administrative|operational) mode:\s*trunk\b', switchport_text):
        raise RuntimeError('Cisco PORT SECURITY запрещён для trunk-порта.')


def precheck_live(child, args, compact_mac, result):
    privilege = run_command(child, 'show privilege', 20)
    result['commands']['show privilege'] = privilege
    privilege_text = '\n'.join(privilege)
    match = re.search(r'Current privilege level is\s+(\d+)', privilege_text, re.IGNORECASE)
    if not match or int(match.group(1)) != 15:
        raise RuntimeError('Для выполнения требуется Cisco privilege level 15.')

    target_port = normalize_port(args.port).lower()
    violation_mode = (
        str(getattr(args, 'entry_type', 'sticky')).strip().lower()
        == 'violation'
    )

    if violation_mode:
        suffix = compact_mac[-4:]
        violation_matches = []
        log_commands = []
        for log_filter in [suffix, suffix.upper()]:
            if log_filter in [item.rsplit(' ', 1)[-1] for item in log_commands]:
                continue
            log_command = 'show logging | include {}'.format(log_filter)
            log_commands.append(log_command)
            log_lines = run_command(child, log_command, 60)
            result['commands'][log_command] = log_lines
            violation_matches = [
                item for item in parse_violation_log(log_lines, compact_mac)
                if normalize_port(item.get('port', '')).lower() == target_port
            ]
            if violation_matches:
                break

        result['violation_matches'] = violation_matches
        result['target_matches'] = violation_matches
        if not violation_matches:
            raise RuntimeError(
                'PSECURE_VIOLATION для этого MAC на указанном порту больше не найден в журнале Cisco.'
            )

        address_command = 'show port-security interface {} address'.format(args.port)
        address_lines = run_command(child, address_command, 60)
        result['commands'][address_command] = address_lines
        entries = parse_secure_entries(address_lines)
        result['observed_secure_entries'] = entries
        result['sticky_on_port'] = [
            entry for entry in entries
            if normalize_port(entry.get('port', '')).lower() == target_port
            and 'sticky' in str(entry.get('entry_type', '')).lower()
        ]
    else:
        address_command = 'show port-security address | include {}'.format(
            format_mac(compact_mac)
        )
        address_lines = run_command(child, address_command, 60)
        result['commands'][address_command] = address_lines
        entries = parse_secure_entries(address_lines)
        target_matches = [
            entry for entry in entries
            if mac_key(entry['mac']) == compact_mac
            and normalize_port(entry['port']).lower() == target_port
            and 'sticky' in entry['entry_type']
        ]
        result['observed_secure_entries'] = entries
        result['target_matches'] = target_matches
        if not target_matches:
            raise RuntimeError(
                'Искомый SecureSticky MAC не найден на указанном физическом порту.'
            )

    running_command = 'show running-config interface {}'.format(args.port)
    running_lines = run_command(child, running_command, 40)
    result['commands'][running_command] = running_lines

    switchport_command = 'show interfaces {} switchport'.format(args.port)
    switchport_lines = run_command(child, switchport_command, 40)
    result['commands'][switchport_command] = switchport_lines
    validate_interface_state(running_lines, switchport_lines)

    result['before_snapshot'] = {
        'interface_config': snapshot_lines(running_lines),
        'switchport': snapshot_lines(switchport_lines),
        'target_secure_entries': result.get('target_matches', []),
        'violation_matches': result.get('violation_matches', []),
        'sticky_on_port': result.get('sticky_on_port', []),
    }
    result['planned_commands'] = (
        ([log_commands[-1], address_command] if violation_mode else [address_command])
        + [
            running_command,
            switchport_command,
            'clear port-security sticky interface {}'.format(args.port),
            'write memory',
            running_command,
            switchport_command,
            'show port-security address | include {}'.format(format_mac(compact_mac)),
        ]
    )
    if violation_mode:
        result['warning'] = (
            'PSECURE_VIOLATION подтверждён по журналу Cisco. Будут очищены ВСЕ sticky MAC '
            'на указанном физическом порту. Старые строки show logging не удаляются.'
        )
    result['ready'] = True
    result['status'] = 'READY'


def postcheck_live(child, args, compact_mac, result):
    running_command = 'show running-config interface {}'.format(args.port)
    switchport_command = 'show interfaces {} switchport'.format(args.port)
    address_command = 'show port-security address | include {}'.format(
        format_mac(compact_mac)
    )

    running_lines = run_command(child, running_command, 40)
    switchport_lines = run_command(child, switchport_command, 40)
    address_lines = run_command(child, address_command, 60)
    result['commands']['POSTCHECK ' + running_command] = running_lines
    result['commands']['POSTCHECK ' + switchport_command] = switchport_lines
    result['commands']['POSTCHECK ' + address_command] = address_lines
    validate_interface_state(running_lines, switchport_lines)

    entries = parse_secure_entries(address_lines)
    target_port = normalize_port(args.port).lower()
    relearned = [
        entry for entry in entries
        if mac_key(entry['mac']) == compact_mac
        and normalize_port(entry['port']).lower() == target_port
        and 'sticky' in entry['entry_type']
    ]
    result['target_relearned_immediately'] = bool(relearned)
    result['final_entries'] = entries
    result['after_snapshot'] = {
        'interface_config': snapshot_lines(running_lines),
        'switchport': snapshot_lines(switchport_lines),
        'target_secure_entries': relearned,
    }
    return bool(relearned)


def main():
    parser = argparse.ArgumentParser(
        description='Cisco one-button Port Security: find target MAC -> clear sticky on port -> save -> verify.'
    )
    parser.add_argument('--vendor', required=True, choices=('cisco',))
    parser.add_argument('--action', required=True, choices=('cisco_portsec',))
    parser.add_argument('--name', required=True)
    parser.add_argument('--host', required=True)
    parser.add_argument('--user', required=True)
    parser.add_argument('--port', required=True)
    parser.add_argument('--mac', required=True)
    parser.add_argument('--vlan', required=True)
    parser.add_argument('--entry-type', choices=('sticky', 'violation'), default='sticky')
    parser.add_argument('--device-count', type=int, default=0)
    parser.add_argument('--protected', action='store_true')
    parser.add_argument('--precheck-only', action='store_true')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    portsec_profile_pin.require_write(args.host)

    result = {
        'ok': False,
        'ready': False,
        'completed': False,
        'changed': False,
        'saved': False,
        'postcheck_ok': False,
        'state_uncertain': False,
        'verify_warning': '',
        'operation': 'cisco_portsec_one_button',
        'status': 'ERROR',
        'switch': args.name,
        'host': args.host,
        'user': args.user,
        'vendor': args.vendor,
        'action': args.action,
        'port': args.port,
        'mac': args.mac,
        'vlan': str(args.vlan),
        'entry_type': str(args.entry_type),
        'commands': {},
        'before_snapshot': {},
        'after_snapshot': {},
        'stages': make_stages(save_required=True),
    }
    child = None
    password = sys.stdin.readline().rstrip('\r\n')
    return_code = 2
    try:
        set_stage(result['stages'], 'PRECHECK', 'RUNNING', 'Live SSH-проверка Cisco.')
        if args.protected:
            raise RuntimeError('Действие запрещено для protected-порта.')
        if not CISCO_PHYSICAL_PORT.fullmatch(str(args.port).strip()):
            raise RuntimeError('Cisco PORT SECURITY разрешён только для физического access-порта.')
        compact_mac = mac_key(args.mac)
        if len(compact_mac) != 12:
            raise RuntimeError('Для действия требуется полный MAC из 12 символов.')
        if not password:
            raise RuntimeError('Пароль не передан в stdin.')

        child = connect_cisco(args, password)
        paging_command = 'terminal length 0'
        result['commands'][paging_command] = child.disable_paging()
        precheck_live(child, args, compact_mac, result)
        if args.entry_type == 'violation':
            set_stage(
                result['stages'],
                'PRECHECK',
                'OK',
                'PSECURE_VIOLATION/MAC/порт/Port Security/access проверены.',
            )
        else:
            set_stage(result['stages'], 'PRECHECK', 'OK', 'MAC/порт/Port Security/access проверены.')

        if args.precheck_only:
            finish_precheck_only(result['stages'])
            result['ok'] = True
            result['message'] = (
                'Cisco PORT SECURITY violation live precheck READY.'
                if args.entry_type == 'violation'
                else 'Cisco PORT SECURITY live precheck READY.'
            )
            return_code = 0
        else:
            clear_command = 'clear port-security sticky interface {}'.format(args.port)
            set_stage(result['stages'], 'CHANGE', 'RUNNING', clear_command)
            result['commands'][clear_command] = run_command(child, clear_command, 60)
            result['changed'] = True
            result['status'] = 'CLEARED_NOT_SAVED'
            set_stage(result['stages'], 'CHANGE', 'OK', 'Sticky-таблица физического порта очищена.')

            set_stage(result['stages'], 'SAVE', 'RUNNING', 'write memory')
            save_lines = child.save()
            result['commands']['write memory'] = save_lines
            save_text = '\n'.join(save_lines)
            if not SAVE_SUCCESS_PATTERN.search(save_text):
                raise RuntimeError(
                    'Cisco вернул приглашение без однозначного подтверждения write memory: {!r}'.format(
                        save_text[-1400:]
                    )
                )
            result['saved'] = True
            set_stage(result['stages'], 'SAVE', 'OK', 'write memory подтверждён устройством.')

            set_stage(result['stages'], 'VERIFY', 'RUNNING', 'Немедленный read-only post-check.')
            try:
                relearned = postcheck_live(child, args, compact_mac, result)
                result['postcheck_ok'] = True
                set_stage(
                    result['stages'],
                    'VERIFY',
                    'OK',
                    'Порт доступен, access/Port Security/sticky-конфигурация сохранены; target MAC {}.'.format(
                        'уже переобучен' if relearned else 'пока не переобучен (допустимо)'
                    ),
                )
                result['status'] = 'COMPLETED'
            except Exception as verify_error:
                result['verify_warning'] = '{}: {}'.format(type(verify_error).__name__, verify_error)
                set_stage(result['stages'], 'VERIFY', 'WARNING', result['verify_warning'])
                result['status'] = 'COMPLETED_VERIFY_WARNING'

            result['completed'] = True
            result['ok'] = True
            result['message'] = (
                (
                    'Cisco: PSECURE_VIOLATION подтверждён; sticky физического порта очищен; '
                    if args.entry_type == 'violation'
                    else 'Cisco: SecureSticky найден; sticky физического порта очищен; '
                )
                + 'write memory подтверждён; немедленный read-only post-check {}.'.format(
                    'успешен' if result['postcheck_ok'] else 'не подтверждён — см. VERIFY WARNING'
                )
            )
            return_code = 0
    except Exception as error:
        _stage, uncertain = mark_failure(result['stages'], error)
        result['state_uncertain'] = bool(uncertain)
        result['status'] = 'UNKNOWN' if uncertain else 'ERROR'
        result['error'] = '{}: {}'.format(type(error).__name__, error)
        return_code = 2
    finally:
        if child is not None:
            try:
                result['cli_engine'] = child.safe_summary()
            except Exception:
                result['cli_engine'] = {
                    'engine': 'portsec_cli_v1',
                    'vendor': 'cisco',
                    'summary_error': True,
                }
            child.close()
        save_result(args.output, result)
    return return_code


if __name__ == '__main__':
    raise SystemExit(main())
