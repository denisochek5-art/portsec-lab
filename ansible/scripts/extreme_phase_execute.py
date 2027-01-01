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

from portsec_cli.extreme import ExtremeSession
from portsec_cli.stages import (
    finish_precheck_only, make_stages, mark_failure, set_stage, snapshot_lines,
)

# ACTIONS-43: Extreme SSH/CLI transport is provided by portsec_cli.
# ACTIONS-55: Extreme PHASE FDB consistency with search adapter

ROOT = Path('/opt/portsec')
RUNTIME = ROOT / 'runtime'
STATE_DIR = RUNTIME / 'extreme-phase-state'

PROMPT = (
    r"(?m)^\r*[^\r\n]*[>#][ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)
MAC_PATTERN = re.compile(r'^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$', re.I)
PORT_PATTERN = re.compile(r'^(?:\d+:)?\d+$')
CLI_ERROR_PATTERN = re.compile(
    r'(?im)^\s*(?:error:|unknown command|invalid input|incomplete command|syntax error)'
)
SAVE_CONFIRM_PATTERN = re.compile(
    r'(?i)(?:do you want to save configuration[^\r\n]*\(y\s*(?:or|/)\s*n\)|'
    r'do you want to save configuration[^\r\n]*\(y/N\)|'
    r'overwrite it\?\s*\(y/N\))\s*$'
)
SAVE_SUCCESS_PATTERN = re.compile(
    r'(?i)(?:configuration saved[^\r\n]*successfully|saving configuration[^\r\n]*done!)'
)
STATE_MAX_AGE = 24 * 60 * 60
MAX_ENDPOINT_MACS = 8
MAX_ENDPOINT_VLANS = 4


def save_result(path, data):
    temporary = str(path) + '.tmp'
    with open(temporary, 'w', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def mac_key(value):
    return re.sub(r'[^0-9a-f]', '', str(value).lower())


def format_mac(compact):
    return ':'.join(compact[i:i + 2] for i in range(0, 12, 2))


def clean_lines(text, command):
    text = str(text or '').replace('\r', '')
    lines = [line.rstrip() for line in text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].strip().lower() == command.strip().lower():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def parse_fdb(lines):
    entries = []
    for line in lines or []:
        parts = str(line).split()
        if len(parts) < 5 or not MAC_PATTERN.match(parts[0]):
            continue
        vlan_match = re.match(r'^(.*)\((\d+)\)$', parts[1])
        if not vlan_match:
            continue
        # Keep PHASE parsing consistent with the Extreme search adapter:
        # EXOS may append a parenthesized annotation to the physical port
        # token (for example 22(1)).  Search already normalizes that to 22;
        # PHASE must do the same or it can reject one FDB row while accepting
        # another MAC on the very same physical port.
        port_token = parts[-1]
        port_match = re.match(
            r'^((?:\d+:)?\d+)(?:\([^)]*\))?$',
            port_token,
        )
        if not port_match:
            continue
        port = port_match.group(1)
        flags = ''.join(parts[3:-1])
        flags_lower = flags.lower()
        entries.append({
            'mac': parts[0].lower(),
            'vlan_name': vlan_match.group(1),
            'vlan': vlan_match.group(2),
            'flags': flags,
            'is_blackhole': 'b' in flags_lower,
            'is_lockdown': 'l' in flags_lower,
            'port': port,
            'raw': str(line),
        })
    return entries


def state_path(args):
    identity = '{}|{}|{}'.format(args.name, args.host, args.port)
    digest = hashlib.sha256(identity.encode('utf-8')).hexdigest()
    return STATE_DIR / (digest + '.json')


def write_state(args, vlans, macs):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(STATE_DIR), 0o700)
    except OSError:
        pass
    path = state_path(args)
    payload = {
        'version': 1,
        'phase': 'unlocked',
        'switch': args.name,
        'host': args.host,
        'port': args.port,
        'target_mac': args.mac,
        'created_at': int(time.time()),
        'vlans': vlans,
        'macs': macs,
    }
    save_result(path, payload)
    return path


def load_state(args):
    path = state_path(args)
    if not path.is_file():
        raise ValueError(
            'PHASE 1 для этого Extreme-порта не зафиксирован. '
            'Сначала выполни PHASE 1.'
        )
    with path.open('r', encoding='utf-8') as stream:
        data = json.load(stream)
    if not isinstance(data, dict) or data.get('phase') != 'unlocked':
        raise ValueError('Некорректное состояние PHASE 1.')
    if (
        str(data.get('switch', '')) != str(args.name)
        or str(data.get('host', '')) != str(args.host)
        or str(data.get('port', '')).lower() != str(args.port).lower()
    ):
        raise ValueError('Состояние PHASE 1 относится к другому порту.')
    created = int(data.get('created_at', 0) or 0)
    if created <= 0 or time.time() - created > STATE_MAX_AGE:
        raise ValueError(
            'PHASE 1 старше 24 часов. Выполни PHASE 1 заново перед PHASE 2.'
        )
    vlans = data.get('vlans') or []
    if not isinstance(vlans, list) or not vlans:
        raise ValueError('В состоянии PHASE 1 нет VLAN.')
    return path, data


def connect_extreme(args, password):
    return ExtremeSession.connect(
        host=args.host,
        user=args.user,
        password=password,
    )


def run_command(session, command, timeout=60):
    return session.run(command, timeout=timeout)


def save_configuration(session):
    return session.save()

def observe_phase1(child, args, compact_mac):
    formatted = format_mac(compact_mac)
    commands = {}
    blackhole_cmd = 'show fdb blackhole'
    target_cmd = 'show fdb ' + formatted
    port_cmd = 'show fdb ports ' + args.port
    commands[blackhole_cmd] = run_command(child, blackhole_cmd)
    commands[target_cmd] = run_command(child, target_cmd)
    commands[port_cmd] = run_command(child, port_cmd)

    target_entries = parse_fdb(commands[target_cmd])
    port_entries = parse_fdb(commands[port_cmd])
    blackhole_entries = parse_fdb(commands[blackhole_cmd])

    # Search and PHASE now use the same three live evidence sources.  Some
    # ExtremeXOS builds omit a blackhole row from the exact-MAC or port view
    # while still showing it in `show fdb blackhole`.  We still require the
    # exact MAC + physical port; this is an additional read-only source, not a
    # relaxation of the safety check.
    matching_target = [
        entry for entry in (target_entries + port_entries + blackhole_entries)
        if mac_key(entry.get('mac', '')) == compact_mac
        and str(entry.get('port', '')).lower() == str(args.port).lower()
    ]
    if not matching_target:
        raise ValueError(
            'MAC {} больше не подтверждается live-FDB на Extreme-порту {}. '
            'PHASE 1 ничего не изменял; повтори поиск перед действием.'.format(
                formatted, args.port
            )
        )

    live_entries = [
        entry for entry in port_entries
        if str(entry.get('port', '')).lower() == str(args.port).lower()
    ]
    # Add the exact target entry if EXOS omits it from the port view (for
    # example while it is represented as blackhole).
    for entry in matching_target:
        identity = (mac_key(entry['mac']), entry['vlan'], entry['port'].lower())
        if not any(
            (mac_key(x['mac']), x['vlan'], x['port'].lower()) == identity
            for x in live_entries
        ):
            live_entries.append(entry)

    macs = sorted({entry['mac'] for entry in live_entries})
    vlan_map = {}
    for entry in live_entries:
        vlan = str(entry.get('vlan', ''))
        if not vlan.isdigit() or not (1 <= int(vlan) <= 4094):
            continue
        vlan_map[vlan] = str(entry.get('vlan_name', ''))

    if not vlan_map:
        raise ValueError('На Extreme-порту не удалось определить VLAN для PHASE 1.')
    if len(macs) > MAX_ENDPOINT_MACS:
        raise ValueError(
            'На порту обнаружено {} MAC; PHASE 1 запрещён для такого порта.'.format(len(macs))
        )
    if len(vlan_map) > MAX_ENDPOINT_VLANS:
        raise ValueError(
            'На порту обнаружено {} VLAN; PHASE 1 запрещён для такого порта.'.format(len(vlan_map))
        )
    if int(args.device_count or 0) > MAX_ENDPOINT_MACS:
        raise ValueError('Поисковый результат похож на транзитный порт; PHASE 1 запрещён.')

    vlans = [
        {'vlan': vlan, 'vlan_name': vlan_map[vlan]}
        for vlan in sorted(vlan_map, key=lambda x: int(x))
    ]
    return commands, live_entries, macs, vlans


def phase2_port_view(child, args):
    command = 'show fdb ports ' + args.port
    return command, run_command(child, command)


def planned_phase1(args, vlans):
    return [
        'show fdb blackhole',
        'show fdb {}'.format(args.mac),
        'show fdb ports {}'.format(args.port),
    ] + [
        'configure port {} vlan {} unlock-learning'.format(args.port, item['vlan'])
        for item in vlans
    ] + ['show fdb ports {}'.format(args.port)]


def planned_phase2(args, vlans):
    return ['show fdb ports {}'.format(args.port)] + [
        'configure port {} vlan {} lock-learning'.format(args.port, item['vlan'])
        for item in vlans
    ] + ['save', 'show fdb ports {}'.format(args.port)]



def restart_admin_state(session, port, result, label):
    command = 'show port {} information detail'.format(port)
    lines = run_command(session, command, timeout=30)
    result['commands'][label + ' ' + command] = lines
    # EXOS detailed port output, including the exact physical port identity.
    identities = [m.group(1) for line in lines
                  for m in [re.match(r'^\s*Port:\s*((?:\d+:)?\d+)\s*$', str(line), re.I)] if m]
    state = [m.group(1)[0].upper() for line in lines
             for m in [re.match(r'^\s*Admin state:\s*(Enabled|Disabled)\b', str(line), re.I)] if m]
    if identities != [port] or len(state) != 1:
        raise ValueError('Не удалось однозначно определить административное состояние порта.')
    if label == 'BEFORE':
        # Avoid bouncing aggregation members even when the old FDB is sparse.
        if any(m.group(1).strip().lower().rstrip('.') != 'load sharing is not enabled'
               for line in lines for m in [re.match(r'^\s*Trunking:\s*(.*)$', str(line), re.I)] if m):
            raise ValueError('Перезапуск транзитного/агрегированного порта запрещён.')
    return state[0]


def execute_restart(args, password, session, result, compact_mac):
    commands, entries, macs, vlans = observe_phase1(session, args, compact_mac)
    result['commands'].update(commands)
    result['before_snapshot'] = {'fdb_entries': entries[:80]}
    if restart_admin_state(session, args.port, result, 'BEFORE') != 'E':
        raise ValueError('Перезапуск разрешён только для административно включённого порта.')
    disable, enable = 'disable port ' + args.port, 'enable port ' + args.port
    result['planned_commands'] = [disable, enable]
    result['ready'] = True
    set_stage(result['stages'], 'PRECHECK', 'OK', 'Endpoint MAC and admin state verified.')
    if args.precheck_only:
        finish_precheck_only(result['stages'])
        result.update(ok=True, status='READY', message='Перезапуск готов.')
        return
    set_stage(result['stages'], 'CHANGE', 'RUNNING', 'Port disable/enable.')
    result['changed'] = True  # a timeout after sending disable may still mean it executed
    try:
        result['commands'][disable] = run_command(session, disable, timeout=30)
        time.sleep(2)
        result['commands'][enable] = run_command(session, enable, timeout=30)
        if restart_admin_state(session, args.port, result, 'AFTER') != 'E':
            raise RuntimeError('Порт не подтверждён как включённый.')
    except Exception as error:
        # If the original session is lost, use a fresh connection to restore admin-up.
        recovery = None
        try:
            recovery = connect_extreme(args, password)
            result['commands']['RECOVERY ' + enable] = run_command(recovery, enable, timeout=30)
            if restart_admin_state(recovery, args.port, result, 'RECOVERY') != 'E':
                raise RuntimeError('Recovery admin-up not confirmed')
            result['rollback_result'] = ['Administrative enable restored']
        except Exception as recovery_error:
            result['rollback_result'] = ['Recovery failed: ' + str(recovery_error)]
            raise RuntimeError('Не подтверждено восстановление порта: ' + str(recovery_error)) from error
        finally:
            if recovery is not None:
                recovery.close()
        # Do not claim a successful bounce after an ambiguous command even if admin-up is restored.
        raise RuntimeError('Перезапуск не подтверждён; административное включение восстановлено.') from error
    set_stage(result['stages'], 'CHANGE', 'OK', 'Disable and enable accepted.')
    set_stage(result['stages'], 'VERIFY', 'OK', 'Administrative state enabled.')
    result.update(ok=True, completed=True, port_bounced=True, postcheck_ok=True,
                  status='COMPLETED', final_port_status='Enabled', message='Порт перезапущен.')


def main():
    parser = argparse.ArgumentParser(description='Extreme manual two-phase Port Security workflow with staged post-check.')
    parser.add_argument('--vendor', required=True, choices=('extreme',))
    parser.add_argument('--action', required=True, choices=('extreme_phase1', 'extreme_phase2', 'extreme_restart'))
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

    save_required = args.action == 'extreme_phase2'
    result = {
        'ok': False,
        'ready': False,
        'completed': False,
        'changed': False,
        'verified_before_save': False,
        'saved': False,
        'save_required': save_required,
        'postcheck_ok': False,
        'port_bounced': False,
        'relocked': False,
        'state_uncertain': False,
        'verify_warning': '',
        'operation': args.action,
        'status': 'ERROR',
        'switch': args.name,
        'host': args.host,
        'user': args.user,
        'vendor': 'extreme',
        'action': args.action,
        'port': args.port,
        'mac': args.mac,
        'vlan': str(args.vlan),
        'commands': {},
        'phase_vlans': [],
        'phase_macs': [],
        'before_snapshot': {},
        'after_snapshot': {},
        'stages': make_stages(save_required=save_required),
    }

    password = sys.stdin.readline().rstrip('\r\n')
    child = None
    successfully_unlocked = []
    successfully_locked = []

    try:
        set_stage(result['stages'], 'PRECHECK', 'RUNNING', 'Live SSH/FDB-проверка Extreme.')
        compact_mac = mac_key(args.mac)
        if len(compact_mac) != 12:
            raise ValueError('Для Extreme PHASE требуется полный MAC из 12 символов.')
        if not PORT_PATTERN.match(str(args.port)):
            raise ValueError('Некорректный порт Extreme: {!r}'.format(args.port))
        if args.protected:
            raise ValueError('Extreme PHASE запрещён для protected-порта.')
        if not password:
            raise ValueError('Пароль не передан в stdin.')

        if args.action == 'extreme_restart':
            child = connect_extreme(args, password)
            execute_restart(args, password, child, result, compact_mac)
        elif args.action == 'extreme_phase2':
            state_file, state = load_state(args)
            vlans = state['vlans']
            result['phase_vlans'] = [str(item['vlan']) for item in vlans]
            result['phase_macs'] = list(state.get('macs') or [])
            child = connect_extreme(args, password)
            port_cmd, port_lines = phase2_port_view(child, args)
            result['commands'][port_cmd] = port_lines
            result['before_snapshot'] = {
                'fdb_port': snapshot_lines(port_lines),
                'phase_vlans': list(result['phase_vlans']),
                'phase_macs': list(result['phase_macs']),
            }
            result['planned_commands'] = planned_phase2(args, vlans)
            result['warning'] = (
                'PHASE 2 вернёт lock-learning только на VLAN, зафиксированных PHASE 1, '
                'выполнит save и затем немедленный read-only show fdb port.'
            )
            result['verified_before_save'] = True
            result['ready'] = True
            set_stage(result['stages'], 'PRECHECK', 'OK', 'PHASE 1 state найден; порт доступен live.')

            if args.precheck_only:
                finish_precheck_only(result['stages'])
                result['ok'] = True
                result['status'] = 'READY'
                result['message'] = 'PHASE 2 готов: состояние PHASE 1 найдено, порт доступен.'
            else:
                set_stage(result['stages'], 'CHANGE', 'RUNNING', 'Возврат lock-learning на VLAN PHASE 1.')
                for item in vlans:
                    command = 'configure port {} vlan {} lock-learning'.format(
                        args.port, item['vlan']
                    )
                    result['commands'][command] = run_command(child, command, timeout=30)
                    successfully_locked.append(item)
                    result['changed'] = True
                result['relocked'] = True
                result['status'] = 'LOCKED_NOT_SAVED'
                set_stage(result['stages'], 'CHANGE', 'OK', 'lock-learning возвращён на всех VLAN PHASE 1.')

                set_stage(result['stages'], 'SAVE', 'RUNNING', 'save')
                result['commands']['save'] = save_configuration(child)
                result['saved'] = True
                result['status'] = 'SAVED'
                set_stage(result['stages'], 'SAVE', 'OK', 'Extreme подтвердил завершение save.')
                try:
                    state_file.unlink()
                except OSError:
                    pass

                set_stage(result['stages'], 'VERIFY', 'RUNNING', 'Немедленный show fdb port read-back.')
                try:
                    after_cmd, after_lines = phase2_port_view(child, args)
                    result['commands']['POSTCHECK ' + after_cmd] = after_lines
                    result['after_snapshot'] = {
                        'fdb_port': snapshot_lines(after_lines),
                    }
                    result['postcheck_ok'] = True
                    set_stage(result['stages'], 'VERIFY', 'OK', 'Порт отвечает после lock-learning + save.')
                    result['status'] = 'COMPLETED'
                except Exception as verify_error:
                    result['verify_warning'] = '{}: {}'.format(type(verify_error).__name__, verify_error)
                    set_stage(result['stages'], 'VERIFY', 'WARNING', result['verify_warning'])
                    result['status'] = 'COMPLETED_VERIFY_WARNING'

                result['completed'] = True
                result['ok'] = True
                result['message'] = (
                    'PHASE 2: lock-learning возвращён, save подтверждён; read-only post-check {}.'.format(
                        'успешен' if result['postcheck_ok'] else 'не подтверждён — см. VERIFY WARNING'
                    )
                )

        else:
            child = connect_extreme(args, password)
            commands, live_entries, macs, vlans = observe_phase1(child, args, compact_mac)
            result['commands'].update(commands)
            result['phase_vlans'] = [str(item['vlan']) for item in vlans]
            result['phase_macs'] = macs
            result['observed_entries'] = live_entries
            result['before_snapshot'] = {
                'fdb_entries': live_entries[:80],
                'phase_vlans': list(result['phase_vlans']),
                'phase_macs': list(result['phase_macs']),
            }
            result['planned_commands'] = planned_phase1(args, vlans)
            result['warning'] = (
                'PHASE 1 выполнит unlock-learning на всех VLAN конечного порта, '
                'запишет phase-state и выполнит немедленный read-only show fdb port. Save не выполняется.'
            )
            result['ready'] = True
            set_stage(result['stages'], 'PRECHECK', 'OK', 'Target MAC, порт, VLAN и endpoint-ограничения проверены live.')

            if args.precheck_only:
                finish_precheck_only(result['stages'])
                result['ok'] = True
                result['status'] = 'READY'
                result['message'] = (
                    'PHASE 1 готов: найдено MAC: {}; VLAN: {}.'.format(
                        len(macs), ', '.join(item['vlan'] for item in vlans)
                    )
                )
            else:
                set_stage(result['stages'], 'CHANGE', 'RUNNING', 'unlock-learning на VLAN конечного порта.')
                for item in vlans:
                    command = 'configure port {} vlan {} unlock-learning'.format(
                        args.port, item['vlan']
                    )
                    result['commands'][command] = run_command(child, command, timeout=30)
                    successfully_unlocked.append(item)
                    result['changed'] = True
                write_state(args, vlans, macs)
                set_stage(result['stages'], 'CHANGE', 'OK', 'unlock-learning выполнен; phase-state записан.')

                set_stage(result['stages'], 'VERIFY', 'RUNNING', 'Немедленный show fdb port read-back.')
                try:
                    verify_cmd, verify_lines = phase2_port_view(child, args)
                    result['commands']['POSTCHECK ' + verify_cmd] = verify_lines
                    result['after_snapshot'] = {
                        'fdb_port': snapshot_lines(verify_lines),
                    }
                    result['postcheck_ok'] = True
                    set_stage(result['stages'], 'VERIFY', 'OK', 'Порт отвечает после unlock-learning; phase-state сохранён.')
                    result['status'] = 'PHASE1_COMPLETED_WAITING'
                except Exception as verify_error:
                    result['verify_warning'] = '{}: {}'.format(type(verify_error).__name__, verify_error)
                    set_stage(result['stages'], 'VERIFY', 'WARNING', result['verify_warning'])
                    result['status'] = 'PHASE1_COMPLETED_VERIFY_WARNING'

                result['completed'] = True
                result['ok'] = True
                result['message'] = (
                    'PHASE 1: unlock-learning включён для VLAN {}. Save не выполнялся. '
                    'Read-only post-check {}. Дождись нужного состояния и нажми PHASE 2.'.format(
                        ', '.join(item['vlan'] for item in vlans),
                        'успешен' if result['postcheck_ok'] else 'не подтверждён — см. VERIFY WARNING'
                    )
                )

    except Exception as error:
        _stage, uncertain = mark_failure(result['stages'], error)
        # Only a partial PHASE 1 is rolled back. A PHASE 2 failure intentionally
        # leaves the saved PHASE 1 state so the operator can retry lock+save.
        if args.action == 'extreme_phase1' and successfully_unlocked and child is not None:
            rollback = []
            rollback_all_ok = True
            for item in reversed(successfully_unlocked):
                command = 'configure port {} vlan {} lock-learning'.format(
                    args.port, item['vlan']
                )
                try:
                    run_command(child, command, timeout=30)
                    rollback.append(command + ': OK')
                except Exception as rollback_error:
                    rollback_all_ok = False
                    rollback.append(command + ': ERROR ' + str(rollback_error))
            result['rollback_result'] = rollback
            if not rollback_all_ok:
                uncertain = True
        result['state_uncertain'] = bool(uncertain)
        result['status'] = 'UNKNOWN' if uncertain else 'ERROR'
        result['error'] = '{}: {}'.format(type(error).__name__, error)

    finally:
        if child is not None:
            try:
                result['cli_engine'] = child.safe_summary()
            except Exception:
                result['cli_engine'] = {
                    'engine': 'portsec_cli_v1',
                    'vendor': 'extreme',
                    'summary_error': True,
                }
            child.close()
        save_result(args.output, result)

    return 0 if result['ok'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
