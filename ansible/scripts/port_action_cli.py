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

from portsec_cli.huawei_ports import HUAWEI_ANY_PORT, huawei_config_name

ROOT = Path('/opt/portsec')
SCRIPTS = ROOT / 'ansible/scripts'
DIAGNOSTICS_ADAPTER = SCRIPTS / 'port_diagnostics_cli.py'
HUAWEI_ADAPTER = SCRIPTS / 'huawei_vrp_cli.py'
HUAWEI_PHASE = SCRIPTS / 'huawei_phase_execute.py'
# ACTIONS-32: Huawei manual PHASE 1 / PHASE 2 precheck
# ACTIONS-34: Huawei single-button sticky clear + Ctrl+Z + save
CISCO_PROBE = SCRIPTS / 'cisco_portsec_probe.py'
CISCO_ONE_BUTTON = SCRIPTS / 'cisco_one_button_execute.py'
# ACTIONS-37: Cisco one-button clear sticky on port + save precheck
EXTREME_ADAPTER = SCRIPTS / 'extreme_exos_cli.py'
EXTREME_RECOVER = SCRIPTS / 'extreme_blackhole_recover.py'
EXTREME_PHASE = SCRIPTS / 'extreme_phase_execute.py'
# ACTIONS-28: Extreme manual PHASE 1 / PHASE 2 precheck

HUAWEI_PORT = HUAWEI_ANY_PORT
CISCO_PORT = re.compile(
    r'^(?:(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|'
    r'Eth|Ethernet|Po|Port-channel)\d+(?:/\d+){0,2})$',
    re.IGNORECASE,
)
EXTREME_PORT = re.compile(r'^(?:\d+:)?\d+$')
EXTREME_MAC = re.compile(
    r'^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$',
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

VALID_ACTIONS = {
    'remove_sticky',
    'remove_blackhole',
    'remove_lockdown',
    'recover_blackhole',
    'relearn_sticky',
    'cisco_portsec',
    'extreme_phase1',
    'extreme_phase2',
    'huawei_portsec',
}
HUAWEI_STICKY_TYPES = {
    'sticky',
    'security',
    'secure',
    'secure-dynamic',
    'secure_dynamic',
}


def save_result(path, data):
    temporary = str(path) + '.tmp'
    with open(temporary, 'w', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def mac_key(value):
    return re.sub(r'[^0-9a-f]', '', str(value).lower())


def format_extreme_mac(compact_mac):
    return ':'.join(
        compact_mac[index:index + 2]
        for index in range(0, 12, 2)
    )


# ACTIONS-20: Huawei port-wide sticky relearn precheck
def huawei_port_name(port):
    return huawei_config_name(port, allow_trunk=True)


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
                completed.stderr[-1200:],
            )
        )
    result = load_json(output_path)
    if completed.returncode != 0 or not result.get('ok', False):
        raise RuntimeError(
            result.get('error')
            or 'Адаптер завершился с кодом {}'.format(completed.returncode)
        )
    return result


def parse_entry(line):
    parts = str(line).split()
    if len(parts) != 4:
        return None
    vlan, mac, entry_type, port = parts
    return {
        'vlan': vlan,
        'mac': mac,
        'entry_type': entry_type.lower(),
        'port': port,
        'raw': str(line),
    }


def unique_entries(result):
    values = []
    seen = set()
    for key in (
        'mac_entries',
        'all_mac_entries',
        'blackhole_entries',
        'all_blackhole_entries',
    ):
        for line in result.get(key) or []:
            value = str(line)
            if value in seen:
                continue
            seen.add(value)
            entry = parse_entry(value)
            if entry:
                values.append(entry)
    return values


def huawei_entry_matches(entry, args, compact_mac):
    if mac_key(entry['mac']) != compact_mac:
        return False
    if str(entry['vlan']) != str(args.vlan):
        return False
    if entry['port'].lower() != args.port.lower():
        return False
    if args.action == 'remove_blackhole':
        return entry['entry_type'] == 'blackhole'
    return entry['entry_type'] in HUAWEI_STICKY_TYPES


def parse_cisco_secure_entries(lines):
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
                'mac': '{}.{}.{}'.format(
                    compact[0:4], compact[4:8], compact[8:12]
                ),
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


def cisco_config_matches(lines, compact_mac, vlan, access_vlan, voice_vlan):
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

        if str(resolved_vlan) != str(vlan):
            continue

        matches.append(
            {
                'line': line,
                'selector': selector or 'implicit-access',
                'resolved_vlan': str(resolved_vlan),
            }
        )
    return matches


def parse_extreme_raw_entries(lines):
    entries = []
    for line in lines:
        parts = str(line).split()
        if len(parts) < 5 or not EXTREME_MAC.match(parts[0]):
            continue

        vlan_token = parts[1]
        vlan_match = re.match(r'^(.*)\((\d+)\)$', vlan_token)
        if not vlan_match:
            continue

        flags = ''.join(parts[3:-1])
        flags_lower = flags.lower()
        port = parts[-1]
        if not EXTREME_PORT.match(port):
            continue

        entries.append(
            {
                'mac': parts[0].lower(),
                'vlan_name': vlan_match.group(1),
                'vlan': vlan_match.group(2),
                'flags': flags,
                'entry_type': (
                    'blackhole'
                    if 'b' in flags_lower
                    else 'lockdown'
                    if 'l' in flags_lower
                    else 'fdb'
                ),
                'port': port,
                'raw': str(line),
            }
        )
    return entries


def run_diagnostics(args, password, output_path):
    command = [
        sys.executable,
        str(DIAGNOSTICS_ADAPTER),
        '--vendor', args.vendor,
        '--name', args.name,
        '--host', args.host,
        '--user', args.user,
        '--port', args.port,
        '--device-count', str(max(0, args.device_count)),
        '--output', str(output_path),
    ]
    if args.protected:
        command.append('--protected')
    result = run_adapter(command, password, output_path, timeout=180)
    diagnostics = result.get('diagnostics') or {}
    if diagnostics.get('protected', False):
        reasons = diagnostics.get('protection_reasons') or []
        raise ValueError(
            'Действие запрещено для защищённого порта: '
            + '; '.join(str(item) for item in reasons)
        )
    return diagnostics


def huawei_precheck(args, password, temporary, result, compact_mac):
    if args.action == 'huawei_portsec':
        if not HUAWEI_PHASE.is_file():
            raise RuntimeError(
                'Не найден Huawei PORT SECURITY-адаптер: {}'.format(HUAWEI_PHASE)
            )
        output = temporary / 'huawei-phase-precheck.json'
        command = [
            sys.executable,
            str(HUAWEI_PHASE),
            '--vendor', 'huawei',
            '--action', args.action,
            '--name', args.name,
            '--host', args.host,
            '--user', args.user,
            '--port', args.port,
            '--mac', args.mac,
            '--vlan', str(args.vlan),
            '--device-count', str(max(0, args.device_count)),
            '--precheck-only',
            '--output', str(output),
        ]
        if args.protected:
            command.append('--protected')
        phase = run_adapter(command, password, output, timeout=300)
        if not phase.get('ready', False):
            raise RuntimeError('Huawei PORT SECURITY precheck не вернул READY.')
        for key in (
            'planned_commands', 'warning', 'commands', 'message',
        ):
            if key in phase:
                result[key] = phase[key]
        result['huawei_portsec_precheck'] = phase
        return

    if args.action not in {
        'remove_sticky',
        'remove_blackhole',
        'relearn_sticky',
    }:
        raise ValueError('Неподдерживаемое Huawei-действие.')

    search_output = temporary / 'search.json'
    search_command = [
        sys.executable,
        str(HUAWEI_ADAPTER),
        '--name', args.name,
        '--host', args.host,
        '--user', args.user,
        '--mac', compact_mac,
        '--output', str(search_output),
    ]
    search_result = run_adapter(
        search_command,
        password,
        search_output,
        timeout=240,
    )
    entries = unique_entries(search_result)
    matches = [
        entry
        for entry in entries
        if huawei_entry_matches(entry, args, compact_mac)
    ]
    result['observed_entries'] = entries
    if len(matches) != 1:
        raise ValueError(
            'Точная запись MAC/VLAN/порт/тип не найдена '
            'либо найдена неоднозначно: {}'.format(len(matches))
        )
    result['matched_entry'] = matches[0]

    if args.action != 'relearn_sticky':
        return

    if re.match(r'^Eth-Trunk\d+$', str(args.port), re.IGNORECASE):
        raise ValueError(
            'Переобучение sticky запрещено для Eth-Trunk.'
        )

    diagnostics = result.get('diagnostics') or {}
    if str(diagnostics.get('mode', '')).strip().lower() == 'trunk':
        raise ValueError(
            'Переобучение sticky запрещено для trunk-порта.'
        )

    sticky_before = [
        entry
        for entry in entries
        if str(entry.get('port', '')).lower() == str(args.port).lower()
        and str(entry.get('entry_type', '')).lower() in HUAWEI_STICKY_TYPES
    ]
    if not sticky_before:
        raise ValueError(
            'На Huawei-порту не найдено sticky-записей для переобучения.'
        )

    display_port = huawei_port_name(args.port)
    clear_command = 'undo mac-address sticky ' + display_port
    result['sticky_before'] = [entry.get('raw', '') for entry in sticky_before]
    result['planned_clear_command'] = clear_command
    result['planned_commands'] = [
        'display mac-address sticky <port>  # первая live-проверка в user view',
        'system-view',
        'display current-configuration interface <port>',
        'display mac-address sticky <port>  # повторная проверка в system-view',
        clear_command,
        'ожидание и verify целевого sticky в system-view (до 45 секунд)',
        'Ctrl+Z',
        'save',
        'локальный postcheck sticky на том же access-порту',
    ]
    result['bounce_required'] = False
    result['port_status'] = str(diagnostics.get('link_state', ''))
    result['warning'] = (
        'Будут очищены ВСЕ sticky MAC только на указанном физическом '
        'Huawei-порту. После первой live-проверки все проверки, очистка, ожидание и verify выполняются из system-view. Port Security и sticky-функция не отключаются. '
        'Trunk/Eth-Trunk запрещены. При неудаче выполняется попытка '
        'вернуть старые sticky-записи; ядро сети не опрашивается.'
    )


def cisco_precheck(args, password, temporary, result, compact_mac):
    if args.action == 'cisco_portsec':
        if not CISCO_ONE_BUTTON.is_file():
            raise RuntimeError(
                'Не найден Cisco PORT SECURITY-адаптер: {}'.format(
                    CISCO_ONE_BUTTON
                )
            )
        output = temporary / 'cisco-portsec-precheck.json'
        command = [
            sys.executable,
            str(CISCO_ONE_BUTTON),
            '--vendor', 'cisco',
            '--action', 'cisco_portsec',
            '--name', args.name,
            '--host', args.host,
            '--user', args.user,
            '--port', args.port,
            '--mac', args.mac,
            '--vlan', str(args.vlan),
            '--device-count', str(max(0, args.device_count)),
            '--precheck-only',
            '--output', str(output),
        ]
        if args.protected:
            command.append('--protected')
        phase = run_adapter(command, password, output, timeout=300)
        if not phase.get('ready', False):
            raise RuntimeError('Cisco PORT SECURITY precheck не вернул READY.')
        for key in (
            'planned_commands', 'warning', 'commands', 'message',
            'observed_secure_entries', 'target_matches',
        ):
            if key in phase:
                result[key] = phase[key]
        result['cisco_portsec_precheck'] = phase
        return

    if args.action not in {
        'remove_sticky',
        'relearn_sticky',
    }:
        raise ValueError(
            'Для Cisco разрешены remove_sticky и relearn_sticky.'
        )

    probe_output = temporary / 'cisco-probe.json'
    probe_command = [
        sys.executable,
        str(CISCO_PROBE),
        '--name', args.name,
        '--host', args.host,
        '--user', args.user,
        '--port', args.port,
        '--output', str(probe_output),
    ]
    probe = run_adapter(
        probe_command,
        password,
        probe_output,
        timeout=240,
    )
    commands = probe.get('commands') or {}
    result['probe_status'] = probe.get('status')

    if args.action == 'recover_port_security':
        normalized_port = normalize_cisco_port(args.port)
        if re.match(r'^(?:Po|Port-channel)', normalized_port, re.IGNORECASE):
            raise ValueError(
                'Восстановление разрешено только для физического Cisco-порта.'
            )

        privilege_command = 'show privilege'
        portsec_command = 'show port-security interface {}'.format(args.port)
        running_command = 'show running-config interface {}'.format(args.port)
        switchport_command = 'show interfaces {} switchport'.format(args.port)

        privilege_text = '\n'.join(commands.get(privilege_command) or [])
        privilege_match = re.search(
            r'Current privilege level is\s+(\d+)',
            privilege_text,
            re.IGNORECASE,
        )
        privilege = int(privilege_match.group(1)) if privilege_match else None

        portsec_text = '\n'.join(commands.get(portsec_command) or [])
        switchport_text = '\n'.join(commands.get(switchport_command) or [])
        running_lines = commands.get(running_command) or []
        running_text = '\n'.join(running_lines)

        def field(text, name):
            match = re.search(
                r'(?im)^\s*{}\s*:\s*(.+?)\s*$'.format(
                    re.escape(name)
                ),
                text,
            )
            return match.group(1).strip() if match else ''

        port_security = field(portsec_text, 'Port Security')
        port_status = field(portsec_text, 'Port Status')
        violation_mode = field(portsec_text, 'Violation Mode')
        operational_mode = field(switchport_text, 'Operational Mode')
        administrative_mode = field(switchport_text, 'Administrative Mode')

        config_port_security = bool(
            re.search(
                r'(?im)^\s*switchport port-security\s*$',
                running_text,
            )
        )
        admin_shutdown = bool(
            re.search(r'(?im)^\s*shutdown\s*$', running_text)
        )

        reasons = []
        if privilege != 15:
            reasons.append('privilege level не равен 15')
        if port_security.lower() != 'enabled':
            reasons.append('Port Security не Enabled')
        if port_status.lower() != 'secure-shutdown':
            reasons.append('Port Status не Secure-shutdown')
        if violation_mode.lower() != 'shutdown':
            reasons.append('Violation Mode не Shutdown')
        if not config_port_security:
            reasons.append('в running-config нет switchport port-security')
        if admin_shutdown:
            reasons.append('порт административно shutdown в running-config')
        mode_text = (operational_mode + ' ' + administrative_mode).lower()
        if 'trunk' in mode_text:
            reasons.append('интерфейс является trunk')

        result['privilege'] = privilege
        result['port_security'] = port_security
        result['port_status'] = port_status
        result['violation_mode'] = violation_mode
        result['operational_mode'] = operational_mode
        result['administrative_mode'] = administrative_mode
        result['config_port_security'] = config_port_security
        result['admin_shutdown'] = admin_shutdown
        result['planned_commands'] = [
            'configure terminal',
            'interface {}'.format(args.port),
            'shutdown',
            'no shutdown',
            'end',
        ]
        result['warning'] = (
            'Порт будет кратковременно административно выключен и включён. '
            'Конфигурация Port Security не удаляется; write memory не нужен.'
        )

        if reasons:
            raise ValueError(
                'Cisco Port Security recovery не готов: ' + '; '.join(reasons)
            )
        return

    if args.action == 'relearn_sticky':
        normalized_port = normalize_cisco_port(args.port)
        if re.match(r'^(?:Po|Port-channel)', normalized_port, re.IGNORECASE):
            raise ValueError(
                'Переобучение sticky разрешено только для физического '
                'Cisco-порта.'
            )

        privilege_command = 'show privilege'
        portsec_command = 'show port-security interface {}'.format(args.port)
        address_command = 'show port-security interface {} address'.format(
            args.port
        )
        running_command = 'show running-config interface {}'.format(args.port)
        switchport_command = 'show interfaces {} switchport'.format(args.port)

        privilege_text = '\n'.join(commands.get(privilege_command) or [])
        privilege_match = re.search(
            r'Current privilege level is\s+(\d+)',
            privilege_text,
            re.IGNORECASE,
        )
        privilege = int(privilege_match.group(1)) if privilege_match else None

        portsec_text = '\n'.join(commands.get(portsec_command) or [])
        switchport_text = '\n'.join(commands.get(switchport_command) or [])
        running_lines = commands.get(running_command) or []
        running_text = '\n'.join(running_lines)

        def field(text, name):
            match = re.search(
                r'(?im)^\s*{}\s*:\s*(.+?)\s*$'.format(
                    re.escape(name)
                ),
                text,
            )
            return match.group(1).strip() if match else ''

        port_security = field(portsec_text, 'Port Security')
        port_status = field(portsec_text, 'Port Status')
        violation_mode = field(portsec_text, 'Violation Mode')
        operational_mode = field(switchport_text, 'Operational Mode')
        administrative_mode = field(switchport_text, 'Administrative Mode')

        config_port_security = bool(
            re.search(
                r'(?im)^\s*switchport port-security\s*$',
                running_text,
            )
        )
        admin_shutdown = bool(
            re.search(r'(?im)^\s*shutdown\s*$', running_text)
        )

        all_secure_entries = parse_cisco_secure_entries(
            commands.get(address_command) or []
        )
        port_entries = [
            entry
            for entry in all_secure_entries
            if normalize_cisco_port(entry['port']).lower()
            == normalized_port.lower()
            and entry['entry_type'] == 'securesticky'
        ]
        selected_matches = [
            entry
            for entry in port_entries
            if mac_key(entry['mac']) == compact_mac
            and str(entry['vlan']) == str(args.vlan)
        ]
        sticky_config_lines = [
            str(line).strip()
            for line in running_lines
            if CISCO_STICKY_CONFIG.fullmatch(str(line).strip())
        ]

        reasons = []
        if privilege != 15:
            reasons.append('privilege level не равен 15')
        if port_security.lower() != 'enabled':
            reasons.append('Port Security не Enabled')
        status_lower = port_status.lower()
        violation_lower = violation_mode.lower()
        bounce_required = False
        if status_lower == 'secure-up':
            bounce_required = False
        elif status_lower == 'secure-shutdown':
            bounce_required = True
            if violation_lower != 'shutdown':
                reasons.append(
                    'для Secure-shutdown ожидается Violation Mode Shutdown'
                )
        else:
            reasons.append(
                'Port Status должен быть Secure-up или Secure-shutdown '
                'для автоматического переобучения'
            )
        if not config_port_security:
            reasons.append('в running-config нет switchport port-security')
        if admin_shutdown:
            reasons.append('порт административно shutdown в running-config')
        mode_text = (operational_mode + ' ' + administrative_mode).lower()
        if 'trunk' in mode_text:
            reasons.append('интерфейс является trunk')
        if not port_entries:
            reasons.append('на порту нет текущих SecureSticky-записей')
        if len(selected_matches) != 1:
            reasons.append(
                'выбранная SecureSticky MAC/VLAN-запись не найдена '
                'однозначно на порту'
            )
        if not sticky_config_lines:
            reasons.append(
                'в running-config не найдено ни одной sticky MAC-строки '
                'для безопасного переобучения'
            )
        if len(port_entries) > 8:
            reasons.append('на порту более 8 SecureSticky-записей')

        clear_command = (
            'clear port-security sticky interface {}'.format(args.port)
        )
        bounce_commands = (
            [
                'configure terminal',
                'interface {}'.format(args.port),
                'shutdown',
                'no shutdown',
                'end',
            ]
            if bounce_required
            else []
        )
        result['privilege'] = privilege
        result['port_security'] = port_security
        result['port_status'] = port_status
        result['violation_mode'] = violation_mode
        result['operational_mode'] = operational_mode
        result['administrative_mode'] = administrative_mode
        result['config_port_security'] = config_port_security
        result['admin_shutdown'] = admin_shutdown
        result['bounce_required'] = bounce_required
        result['planned_bounce_commands'] = bounce_commands
        result['matched_entry'] = (
            selected_matches[0] if len(selected_matches) == 1 else None
        )
        result['sticky_before'] = port_entries
        result['sticky_config_before'] = sticky_config_lines
        result['planned_clear_command'] = clear_command
        result['planned_commands'] = (
            [clear_command]
            + bounce_commands
            + [
                portsec_command,
                address_command,
                running_command,
                'write memory',
            ]
        )
        if bounce_required:
            result['warning'] = (
                'Будут очищены ВСЕ sticky MAC на выбранном порту. Порт сейчас '
                'Secure-shutdown, поэтому после clear PortSec автоматически '
                'выполнит shutdown/no shutdown, дождётся нового SecureSticky '
                'и выполнит write memory только после успешной проверки.'
            )
        else:
            result['warning'] = (
                'Будут очищены ВСЕ sticky MAC на выбранном порту. Порт сейчас '
                'Secure-up, поэтому shutdown/no shutdown не выполняется. '
                'PortSec дождётся нового SecureSticky и выполнит write memory '
                'только после успешной проверки.'
            )

        if reasons:
            raise ValueError(
                'Cisco sticky relearn не готов: ' + '; '.join(reasons)
            )
        return

    address_command = 'show port-security interface {} address'.format(
        args.port
    )
    running_command = 'show running-config interface {}'.format(args.port)
    switchport_command = 'show interfaces {} switchport'.format(args.port)

    secure_entries = parse_cisco_secure_entries(
        commands.get(address_command) or []
    )
    matches = [
        entry
        for entry in secure_entries
        if mac_key(entry['mac']) == compact_mac
        and str(entry['vlan']) == str(args.vlan)
        and normalize_cisco_port(entry['port']).lower()
        == normalize_cisco_port(args.port).lower()
        and entry['entry_type'] == 'securesticky'
    ]
    result['observed_entries'] = secure_entries
    if len(matches) != 1:
        raise ValueError(
            'Cisco SecureSticky MAC/VLAN/порт не найден '
            'либо найден неоднозначно: {}'.format(len(matches))
        )

    access_vlan, voice_vlan = parse_switchport_vlans(
        commands.get(switchport_command) or []
    )
    config_matches = cisco_config_matches(
        commands.get(running_command) or [],
        compact_mac,
        str(args.vlan),
        access_vlan,
        voice_vlan,
    )
    if len(config_matches) != 1:
        raise ValueError(
            'Точная sticky-строка в running-config не найдена '
            'либо найдена неоднозначно: {}'.format(len(config_matches))
        )

    result['matched_entry'] = matches[0]
    result['matched_config_line'] = config_matches[0]['line']
    result['config_vlan_selector'] = config_matches[0]['selector']
    result['planned_remove_command'] = (
        'no ' + config_matches[0]['line']
    )


def extreme_precheck(args, password, temporary, result, compact_mac):
    if args.action in {'extreme_phase1', 'extreme_phase2'}:
        if not EXTREME_PHASE.is_file():
            raise RuntimeError(
                'Не найден Extreme PHASE-адаптер: {}'.format(EXTREME_PHASE)
            )
        output = temporary / 'extreme-phase-precheck.json'
        command = [
            sys.executable,
            str(EXTREME_PHASE),
            '--vendor', 'extreme',
            '--action', args.action,
            '--name', args.name,
            '--host', args.host,
            '--user', args.user,
            '--port', args.port,
            '--mac', format_extreme_mac(compact_mac),
            '--vlan', str(args.vlan),
            '--device-count', str(max(0, args.device_count)),
            '--precheck-only',
            '--output', str(output),
        ]
        if args.protected:
            command.append('--protected')
        phase = run_adapter(command, password, output, timeout=300)
        if not phase.get('ready', False):
            raise RuntimeError('Extreme PHASE precheck не вернул READY.')
        for key in (
            'planned_commands', 'warning', 'phase_vlans', 'phase_macs',
            'observed_entries', 'commands',
        ):
            if key in phase:
                result[key] = phase[key]
        result['phase_precheck'] = phase
        return

    if args.action != 'remove_lockdown':
        raise ValueError(
            'Для Extreme сейчас разрешено только remove_lockdown.'
        )

    search_output = temporary / 'extreme-search.json'
    search_command = [
        sys.executable,
        str(EXTREME_ADAPTER),
        '--name', args.name,
        '--host', args.host,
        '--user', args.user,
        '--mac', compact_mac,
        '--output', str(search_output),
    ]
    search_result = run_adapter(
        search_command,
        password,
        search_output,
        timeout=240,
    )

    entries = unique_entries(search_result)
    matches = [
        entry
        for entry in entries
        if mac_key(entry['mac']) == compact_mac
        and str(entry['vlan']) == str(args.vlan)
        and str(entry['port']).lower() == str(args.port).lower()
        and entry['entry_type'] == 'lockdown'
    ]
    result['observed_entries'] = entries

    if len(matches) != 1:
        raise ValueError(
            'Extreme lockdown MAC/VLAN/порт не найден '
            'либо найден неоднозначно: {}'.format(len(matches))
        )

    raw_entries = []
    for lines in (search_result.get('commands') or {}).values():
        raw_entries.extend(parse_extreme_raw_entries(lines or []))

    raw_matches = [
        entry
        for entry in raw_entries
        if mac_key(entry['mac']) == compact_mac
        and str(entry['vlan']) == str(args.vlan)
        and str(entry['port']).lower() == str(args.port).lower()
        and entry['entry_type'] == 'lockdown'
        and 's' in entry['flags'].lower()
        and 'p' in entry['flags'].lower()
        and 'l' in entry['flags'].lower()
        and 'b' not in entry['flags'].lower()
    ]

    unique_raw = []
    seen = set()
    for entry in raw_matches:
        identity = (
            mac_key(entry['mac']),
            entry['vlan'],
            entry['vlan_name'],
            entry['port'],
            entry['flags'].lower(),
        )
        if identity in seen:
            continue
        seen.add(identity)
        unique_raw.append(entry)

    if len(unique_raw) != 1:
        raise ValueError(
            'Точная Extreme sp+l запись и имя VLAN не найдены '
            'либо найдены неоднозначно: {}'.format(len(unique_raw))
        )

    matched_raw = unique_raw[0]
    formatted_mac = format_extreme_mac(compact_mac)
    result['matched_entry'] = matches[0]
    result['matched_raw_entry'] = matched_raw
    result['vlan_name'] = matched_raw['vlan_name']
    result['planned_remove_command'] = (
        'delete fdb {} vlan {}'.format(
            formatted_mac,
            matched_raw['vlan_name'],
        )
    )



def extreme_recover_precheck(
    args,
    password,
    temporary,
    result,
    compact_mac,
):
    if args.action != 'recover_blackhole':
        raise ValueError(
            'Для Extreme recover-precheck требуется recover_blackhole.'
        )
    if not EXTREME_RECOVER.is_file():
        raise RuntimeError(
            'Не найден Extreme recover-адаптер: {}'.format(
                EXTREME_RECOVER
            )
        )

    output = temporary / 'extreme-recover-precheck.json'
    command = [
        sys.executable,
        str(EXTREME_RECOVER),
        '--vendor', 'extreme',
        '--action', 'recover_blackhole',
        '--name', args.name,
        '--host', args.host,
        '--user', args.user,
        '--port', args.port,
        '--mac', format_extreme_mac(compact_mac),
        '--vlan', str(args.vlan),
        '--device-count', str(max(0, args.device_count)),
        '--precheck-only',
        '--output', str(output),
    ]
    if args.protected:
        command.append('--protected')

    precheck = run_adapter(
        command,
        password,
        output,
        timeout=420,
    )
    if not precheck.get('ready', False):
        raise RuntimeError(
            'Extreme recover-precheck не вернул READY.'
        )

    for key in (
        'matched_entry',
        'matched_config_line',
        'vlan_name',
        'planned_commands',
        'warning',
        'neighbor_lockdowns_before',
        'blackholes_on_port_before',
    ):
        if key in precheck:
            result[key] = precheck[key]

    result['recover_precheck'] = precheck

def main():
    parser = argparse.ArgumentParser(
        description=(
            'PortSec action precheck. '
            'Команды изменения не выполняются.'
        )
    )
    parser.add_argument(
        '--vendor',
        required=True,
        choices=('huawei', 'cisco', 'extreme'),
    )
    parser.add_argument(
        '--action',
        required=True,
        choices=tuple(sorted(VALID_ACTIONS)),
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
        'ready': False,
        'dry_run': True,
        'operation': 'port_action_precheck',
        'status': 'ERROR',
        'switch': args.name,
        'host': args.host,
        'user': args.user,
        'vendor': args.vendor,
        'action': args.action,
        'port': args.port,
        'mac': args.mac,
        'vlan': str(args.vlan),
    }

    password = sys.stdin.readline().rstrip('\n')

    try:
        compact_mac = mac_key(args.mac)
        if len(compact_mac) != 12:
            raise ValueError(
                'Для действия требуется полный MAC из 12 символов.'
            )
        if args.vendor == 'huawei' and not HUAWEI_PORT.match(args.port):
            raise ValueError(
                'Некорректный порт Huawei: {!r}'.format(args.port)
            )
        if args.vendor == 'cisco' and not CISCO_PORT.match(args.port):
            raise ValueError(
                'Некорректный порт Cisco: {!r}'.format(args.port)
            )
        if args.vendor == 'extreme' and not EXTREME_PORT.match(args.port):
            raise ValueError(
                'Некорректный порт Extreme: {!r}'.format(args.port)
            )
        if not str(args.vlan).isdigit():
            raise ValueError('VLAN должен быть числом.')
        vlan = int(args.vlan)
        if vlan < 1 or vlan > 4094:
            raise ValueError('VLAN должен быть в диапазоне 1–4094.')
        if not password:
            raise ValueError('Пароль не передан в stdin.')
        if not DIAGNOSTICS_ADAPTER.is_file():
            raise RuntimeError(
                'Не найден адаптер диагностики: {}'.format(
                    DIAGNOSTICS_ADAPTER
                )
            )
        if args.vendor == 'huawei' and not HUAWEI_ADAPTER.is_file():
            raise RuntimeError(
                'Не найден Huawei-адаптер: {}'.format(HUAWEI_ADAPTER)
            )
        if args.vendor == 'cisco' and not CISCO_PROBE.is_file():
            raise RuntimeError(
                'Не найден Cisco probe: {}'.format(CISCO_PROBE)
            )
        if args.vendor == 'extreme' and not EXTREME_ADAPTER.is_file():
            raise RuntimeError(
                'Не найден Extreme-адаптер: {}'.format(EXTREME_ADAPTER)
            )

        with tempfile.TemporaryDirectory(
            prefix='portsec-action-precheck-'
        ) as temporary_directory:
            temporary = Path(temporary_directory)
            if not (
                (args.vendor == 'huawei' and args.action == 'huawei_portsec')
                or (args.vendor == 'cisco' and args.action == 'cisco_portsec')
            ):
                diagnostics_output = temporary / 'diagnostics.json'
                result['diagnostics'] = run_diagnostics(
                    args,
                    password,
                    diagnostics_output,
                )

            if args.vendor == 'huawei':
                huawei_precheck(
                    args,
                    password,
                    temporary,
                    result,
                    compact_mac,
                )
            elif args.vendor == 'cisco':
                cisco_precheck(
                    args,
                    password,
                    temporary,
                    result,
                    compact_mac,
                )
            else:
                if args.action == 'recover_blackhole':
                    extreme_recover_precheck(
                        args,
                        password,
                        temporary,
                        result,
                        compact_mac,
                    )
                else:
                    extreme_precheck(
                        args,
                        password,
                        temporary,
                        result,
                        compact_mac,
                    )

            result['status'] = 'READY'
            result['ready'] = True
            result['ok'] = True
            result['message'] = (
                'Повторная SSH-проверка успешна. '
                'Команды изменения и сохранения не выполнялись.'
            )

    except Exception as error:
        result['status'] = 'NOT_READY'
        result['error'] = '{}: {}'.format(type(error).__name__, error)

    save_result(args.output, result)
    return 0 if result['ok'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
