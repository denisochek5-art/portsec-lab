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

from portsec_cli.huawei_ports import HUAWEI_ANY_PORT, huawei_config_name

ROOT = Path('/opt/portsec')
SCRIPTS = ROOT / 'ansible/scripts'
PRECHECK_ADAPTER = SCRIPTS / 'port_action_cli.py'

HUAWEI_PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"(?:<[^>\r\n]+>|\[[^\]\r\n]+\])"
    r"[ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)

HUAWEI_PORT = HUAWEI_ANY_PORT

MAC_PATTERN = re.compile(
    r'^[0-9a-f]{4}(?:-[0-9a-f]{4}){2}$',
    re.IGNORECASE,
)

CLI_ERROR_PATTERN = re.compile(
    r'(?im)^\s*(?:'
    r'error:|'
    r'unrecognized command|'
    r'wrong parameter|'
    r'incomplete command|'
    r'too many parameters'
    r')'
)

SAVE_CONFIRM_PATTERN = re.compile(
    r'(?i)(?:continue\?\s*(?:\(y/n\)|\[y/n\])|'
    r'are you sure[^\r\n]*\[y/n\])\s*:?\s*$'
)

SAVE_FILENAME_PATTERN = re.compile(
    r'(?i)please input the file name'
)

SAVE_SUCCESS_PATTERN = re.compile(
    r'(?i)(?:configuration file had been saved successfully|'
    r'save the configuration successfully|'
    r'configuration file[^\r\n]*saved successfully)'
)


def save_result(path, data):
    temporary = str(path) + '.tmp'

    with open(temporary, 'w', encoding='utf-8') as stream:
        json.dump(
            data,
            stream,
            ensure_ascii=False,
            indent=2,
        )
        stream.write('\n')

    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def mac_key(value):
    return re.sub(
        r'[^0-9a-f]',
        '',
        str(value).lower(),
    )


def format_mac(compact_mac):
    return '-'.join(
        compact_mac[index:index + 4]
        for index in range(0, len(compact_mac), 4)
    )


def huawei_port_name(port):
    return huawei_config_name(port, allow_trunk=True)


def clean_lines(text, command):
    text = text.replace('\r', '')
    lines = [line.rstrip() for line in text.splitlines()]

    while lines and not lines[0].strip():
        lines.pop(0)

    if lines and lines[0].strip() == command:
        lines.pop(0)

    while lines and not lines[-1].strip():
        lines.pop()

    return lines


def normalize_fdb(lines):
    entries = []

    for line in lines:
        parts = str(line).split()

        if len(parts) < 4:
            continue

        if not MAC_PATTERN.match(parts[0]):
            continue

        entries.append(
            {
                'mac': parts[0].lower(),
                'vlan': parts[1].split('/', 1)[0],
                'port': parts[2],
                'entry_type': parts[3].lower(),
                'raw': str(line),
            }
        )

    return entries


def target_sticky_entries(entries, compact_mac, vlan, port):
    return [
        entry
        for entry in entries
        if mac_key(entry.get('mac', '')) == compact_mac
        and str(entry.get('vlan', '')) == str(vlan)
        and str(entry.get('port', '')).lower() == str(port).lower()
        and str(entry.get('entry_type', '')).lower() == 'sticky'
    ]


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
            or 'Адаптер завершился с кодом {}'.format(
                completed.returncode
            )
        )

    return result


def run_command(child, command, timeout):
    child.sendline(command)

    state = child.expect(
        [
            HUAWEI_PROMPT,
            r'(?i)permission denied',
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=timeout,
    )

    if state != 0:
        output_tail = (child.before or '')[-2000:]
        raise RuntimeError(
            'Команда {!r} не вернула приглашение; '
            'состояние {}; вывод: {!r}'.format(
                command,
                state,
                output_tail,
            )
        )

    lines = clean_lines(child.before, command)
    diagnostic = '\n'.join(lines)

    if CLI_ERROR_PATTERN.search(diagnostic):
        raise RuntimeError(
            'Huawei VRP отклонил команду {!r}: {!r}'.format(
                command,
                diagnostic[-1200:],
            )
        )

    return lines


def save_configuration(child):
    child.sendline('save')
    transcript = []
    confirmed = False
    saved = False

    for _ in range(8):
        state = child.expect(
            [
                SAVE_CONFIRM_PATTERN,
                SAVE_FILENAME_PATTERN,
                SAVE_SUCCESS_PATTERN,
                HUAWEI_PROMPT,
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
                raise RuntimeError(
                    'Huawei повторно запросил подтверждение save.'
                )
            child.sendline('y')
            confirmed = True
            continue

        if state == 1:
            raise RuntimeError(
                'Команда save запросила имя файла. '
                'Автоматический выбор имени запрещён.'
            )

        if state == 2:
            saved = True
            continue

        if state == 3:
            if saved or SAVE_SUCCESS_PATTERN.search(combined):
                return clean_lines(combined, 'save')
            raise RuntimeError(
                'Huawei вернул приглашение без подтверждения '
                'успешного сохранения: {!r}'.format(
                    combined[-1600:]
                )
            )

        if state == 4:
            raise RuntimeError('Permission denied во время save.')

        if state == 5:
            raise RuntimeError('SSH-сессия закрылась во время save.')

        raise RuntimeError(
            'Тайм-аут сохранения конфигурации: {!r}'.format(
                combined[-1600:]
            )
        )

    raise RuntimeError('Не удалось завершить save однозначно.')


# ACTIONS-20: Huawei port-wide sticky relearn executor
# ACTIONS-20B: after initial sticky check, Huawei relearn stays in system-view until verify
# ACTIONS-21: strict Ctrl+Z, post-save system-view postcheck, no rollback after verify
# HUAWEI_PROMPT accepts both <user-view> and [system-view].  For destructive
# actions we must distinguish them explicitly before save and after postcheck.
HUAWEI_USER_PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"<[^>\r\n]+>"
    r"[ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)

HUAWEI_SYSTEM_PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"\[[^\]\r\n]+\]"
    r"[ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)

HUAWEI_STICKY_TYPES = {
    'sticky',
    'security',
    'secure',
    'secure-dynamic',
    'secure_dynamic',
}


def sticky_entries_for_port(entries, port):
    return [
        entry
        for entry in entries
        if str(entry.get('port', '')).lower() == str(port).lower()
        and str(entry.get('entry_type', '')).lower() in HUAWEI_STICKY_TYPES
    ]


def sticky_key(entry):
    return (
        mac_key(entry.get('mac', '')),
        str(entry.get('vlan', '')),
    )


def force_user_view(child):
    # Ctrl+Z is mandatory.  Do not accept a generic Huawei prompt here:
    # HUAWEI_PROMPT also matches [system-view], which previously allowed save
    # to start while the session was still in configuration mode.
    child.sendcontrol('z')
    state = child.expect(
        [
            HUAWEI_USER_PROMPT,
            HUAWEI_SYSTEM_PROMPT,
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=10,
    )
    if state == 0:
        return
    if state == 1:
        raise RuntimeError(
            'Ctrl+Z отправлен, но Huawei остался в system-view; save запрещён.'
        )
    if state == 2:
        raise RuntimeError('SSH-сессия закрылась во время Ctrl+Z.')
    raise RuntimeError('Тайм-аут ожидания Huawei user view после Ctrl+Z.')


def rollback_relearn(child, display_port, short_port, sticky_before, result, save_after):
    rollback = []
    force_user_view(child)

    check_command = 'display mac-address sticky ' + display_port
    current_lines = run_command(child, check_command, timeout=60)
    current_entries = sticky_entries_for_port(
        normalize_fdb(current_lines),
        short_port,
    )
    current_keys = {sticky_key(entry) for entry in current_entries}
    missing = [
        entry for entry in sticky_before
        if sticky_key(entry) not in current_keys
    ]

    if missing:
        run_command(child, 'system-view', timeout=15)
        run_command(child, 'interface ' + display_port, timeout=15)
        for entry in missing:
            command = (
                'port-security mac-address sticky '
                + str(entry['mac'])
                + ' vlan '
                + str(entry['vlan'])
            )
            try:
                run_command(child, command, timeout=30)
                rollback.append(command + ': OK')
            except Exception as error:
                # A MAC can relearn naturally between the read and restore.
                # Final verification below is authoritative.
                rollback.append(command + ': ' + str(error))
        run_command(child, 'return', timeout=15)

    verify_lines = run_command(child, check_command, timeout=60)
    verify_entries = sticky_entries_for_port(
        normalize_fdb(verify_lines),
        short_port,
    )
    verify_keys = {sticky_key(entry) for entry in verify_entries}
    still_missing = [
        entry for entry in sticky_before
        if sticky_key(entry) not in verify_keys
    ]
    if still_missing:
        raise RuntimeError(
            'Rollback не восстановил {} старых sticky-записей.'.format(
                len(still_missing)
            )
        )

    if save_after:
        save_configuration(child)
        rollback.append('save rollback: OK')

    result['rollback_result'] = rollback or ['old sticky already present: OK']
    result['rollback_restored'] = True


def execute_relearn_sticky(args, password, result, display_port, compact_mac, vlan):
    if re.match(r'^Eth-Trunk\d+$', str(args.port), re.IGNORECASE):
        raise ValueError(
            'Переобучение sticky разрешено только на физическом Huawei-порту.'
        )

    formatted_mac = format_mac(compact_mac)
    child = None
    sticky_before = []

    try:
        with tempfile.TemporaryDirectory(
            prefix='portsec-huawei-relearn-'
        ) as temporary_directory:
            temporary = Path(temporary_directory)
            precheck_output = temporary / 'precheck.json'
            precheck_command = [
                sys.executable,
                str(PRECHECK_ADAPTER),
                '--vendor', 'huawei',
                '--action', 'relearn_sticky',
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
                raise RuntimeError('Huawei relearn precheck не вернул READY.')
            result['precheck'] = precheck
            result['status'] = 'PRECHECK_OK'

        child = connect_huawei(args, password)
        paging = 'screen-length 0 temporary'
        result['commands'][paging] = run_command(child, paging, timeout=15)

        # First live check is intentionally performed in Huawei user view.
        # From the next action onward we enter system-view and stay there
        # through config validation, clear, wait and verification.
        sticky_command = 'display mac-address sticky ' + display_port
        initial_lines = run_command(child, sticky_command, timeout=60)
        result['commands'][sticky_command + ' [initial-user-view]'] = initial_lines
        initial_entries = sticky_entries_for_port(
            normalize_fdb(initial_lines),
            args.port,
        )
        if not initial_entries:
            raise RuntimeError(
                'Перед переобучением на порту не найдено sticky-записей.'
            )
        if not target_sticky_entries(
            initial_entries,
            compact_mac,
            vlan,
            args.port,
        ):
            raise RuntimeError(
                'Перед очисткой целевая sticky MAC/VLAN/порт уже отсутствует.'
            )

        result['commands']['system-view'] = run_command(
            child,
            'system-view',
            timeout=15,
        )
        result['system_view_from_second_step'] = True

        config_command = (
            'display current-configuration interface ' + display_port
        )
        config_lines = run_command(child, config_command, timeout=45)
        result['commands'][config_command + ' [system-view]'] = config_lines
        config_text = '\n'.join(config_lines)

        if re.search(
            r'(?im)^\s*port\s+link-type\s+trunk\s*$',
            config_text,
        ):
            raise ValueError('Huawei relearn запрещён для trunk-порта.')
        if not re.search(
            r'(?im)^\s*port-security\s+enable\s*$',
            config_text,
        ):
            raise ValueError('На порту не включён port-security enable.')
        if not re.search(
            r'(?im)^\s*port-security\s+mac-address\s+sticky\s*$',
            config_text,
        ):
            raise ValueError(
                'На порту не включён port-security mac-address sticky.'
            )
        if re.search(r'(?im)^\s*shutdown\s*$', config_text):
            raise ValueError('Порт административно shutdown.')

        # Repeat the sticky check inside system-view immediately before clear.
        # This closes the race between the initial read and the destructive step.
        before_lines = run_command(child, sticky_command, timeout=60)
        result['commands'][sticky_command + ' [system-view-before-clear]'] = before_lines
        sticky_before = sticky_entries_for_port(
            normalize_fdb(before_lines),
            args.port,
        )
        if not sticky_before:
            raise RuntimeError(
                'Перед очисткой в system-view sticky-записи уже отсутствуют.'
            )
        if not target_sticky_entries(
            sticky_before,
            compact_mac,
            vlan,
            args.port,
        ):
            raise RuntimeError(
                'Перед очисткой в system-view целевая sticky MAC/VLAN/порт отсутствует.'
            )

        result['sticky_before'] = sticky_before
        result['sticky_before_count'] = len(sticky_before)

        clear_command = 'undo mac-address sticky ' + display_port
        result['planned_clear_command'] = clear_command
        result['commands'][clear_command] = run_command(
            child,
            clear_command,
            timeout=45,
        )
        result['changed'] = True
        result['sticky_cleared'] = True
        result['status'] = 'CLEARED_WAITING_RELEARN'

        # Keep Huawei system-view active while waiting for and verifying
        # the new sticky entry. VRP accepts display commands in system-view.
        deadline = time.monotonic() + 45.0
        learned_entries = []
        attempts = 0
        while True:
            attempts += 1
            lines = run_command(child, sticky_command, timeout=60)
            learned_entries = sticky_entries_for_port(
                normalize_fdb(lines),
                args.port,
            )
            if target_sticky_entries(
                learned_entries,
                compact_mac,
                vlan,
                args.port,
            ):
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    'За 45 секунд целевой Huawei sticky MAC не переобучился '
                    'на точной паре порт/VLAN.'
                )
            time.sleep(3)

        # Give other currently active phone/PC MACs a short settle window.
        time.sleep(5)
        settle_lines = run_command(child, sticky_command, timeout=60)
        learned_entries = sticky_entries_for_port(
            normalize_fdb(settle_lines),
            args.port,
        )
        if not target_sticky_entries(
            learned_entries,
            compact_mac,
            vlan,
            args.port,
        ):
            raise RuntimeError(
                'Целевой sticky исчез во время контрольного ожидания.'
            )

        learned_macs = sorted({entry['mac'] for entry in learned_entries})
        result['relearn_attempts'] = attempts
        result['relearned_count'] = len(learned_macs)
        result['learned_macs'] = learned_macs
        result['verification_entries'] = learned_entries
        result['verified_before_save'] = True
        result['status'] = 'RELEARNED_NOT_SAVED'

        # Leave system-view with a real Ctrl+Z and require an exact <user-view>
        # prompt before save.  A generic Huawei prompt is not sufficient.
        force_user_view(child)
        result['commands']['Ctrl+Z [after-verify]'] = ['user-view-confirmed']
        result['user_view_before_save'] = True

        save_lines = save_configuration(child)
        result['commands']['save'] = save_lines
        result['saved'] = True
        result['status'] = 'SAVED_POSTCHECK_PENDING'

        # User requirement: after save, enter system-view again, perform all
        # local checks there, then leave with Ctrl+Z once more.
        post_system_lines = run_command(child, 'system-view', timeout=15)
        result['commands']['system-view [post-save-postcheck]'] = post_system_lines

        post_config_lines = run_command(child, config_command, timeout=45)
        result['commands'][config_command + ' [post-save-system-view]'] = post_config_lines
        post_config_text = '\n'.join(post_config_lines)
        if re.search(
            r'(?im)^\s*port\s+link-type\s+trunk\s*$',
            post_config_text,
        ):
            raise RuntimeError('После save порт неожиданно определился как trunk.')
        if not re.search(
            r'(?im)^\s*port-security\s+enable\s*$',
            post_config_text,
        ):
            raise RuntimeError('После save отсутствует port-security enable.')
        if not re.search(
            r'(?im)^\s*port-security\s+mac-address\s+sticky\s*$',
            post_config_text,
        ):
            raise RuntimeError(
                'После save отсутствует port-security mac-address sticky.'
            )
        if re.search(r'(?im)^\s*shutdown\s*$', post_config_text):
            raise RuntimeError('После save порт административно shutdown.')

        postcheck_lines = run_command(child, sticky_command, timeout=60)
        postcheck_entries = sticky_entries_for_port(
            normalize_fdb(postcheck_lines),
            args.port,
        )
        if not target_sticky_entries(
            postcheck_entries,
            compact_mac,
            vlan,
            args.port,
        ):
            raise RuntimeError(
                'После save system-view postcheck не подтвердил целевой sticky.'
            )

        mac_postcheck_command = 'display mac-address | include ' + str(args.port)
        mac_postcheck_lines = run_command(
            child,
            mac_postcheck_command,
            timeout=60,
        )
        result['commands'][mac_postcheck_command + ' [post-save-system-view]'] = mac_postcheck_lines
        result['postcheck'] = {
            'scope': 'local_access_switch',
            'mode': 'system-view',
            'config_command': config_command,
            'config_lines': post_config_lines,
            'sticky_command': sticky_command,
            'sticky_lines': postcheck_lines,
            'mac_command': mac_postcheck_command,
            'mac_lines': mac_postcheck_lines,
        }
        result['final_entries'] = postcheck_entries

        force_user_view(child)
        result['commands']['Ctrl+Z [after-postcheck]'] = ['user-view-confirmed']
        result['user_view_after_postcheck'] = True
        result['postcheck_ok'] = True
        result['completed'] = True
        result['ok'] = True
        result['status'] = 'COMPLETED'
        result['message'] = (
            'Все старые sticky на физическом Huawei-порту очищены; '
            'целевой MAC переобучен как sticky, конфигурация сохранена и '
            'локальный postcheck успешен. Ядро сети не опрашивалось.'
        )

    except Exception:
        if result.get('changed') and child is not None and child.isalive():
            if result.get('verified_before_save'):
                # Once the target sticky was positively verified, restoring the
                # old sticky set can re-introduce stale phone/data VLAN records.
                # Save/postcheck failures are reported, but do not mutate the
                # already verified relearned state.
                result['rollback_result'] = [
                    'SKIPPED after verified=True: old sticky rollback suppressed'
                ]
                result['rollback_skipped_after_verify'] = True
            else:
                try:
                    rollback_relearn(
                        child,
                        display_port,
                        args.port,
                        sticky_before,
                        result,
                        save_after=bool(result.get('saved')),
                    )
                except Exception as rollback_error:
                    result['rollback_result'] = [
                        'ROLLBACK ERROR: {}'.format(rollback_error)
                    ]
                    result['rollback_restored'] = False
        raise

    finally:
        if child is not None and child.isalive():
            try:
                force_user_view(child)
            except Exception:
                pass
            child.sendline('quit')
            child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=5)
            child.close(force=True)


def connect_huawei(args, password):
    ssh_arguments = [
        '-tt',
        '-o',
        'ConnectTimeout=8',
        '-o',
        'KexAlgorithms=+diffie-hellman-group14-sha1',
        '-o',
        'HostKeyAlgorithms=+ssh-rsa',
        '-o',
        'PreferredAuthentications=password,keyboard-interactive',
        '-o',
        'PubkeyAuthentication=no',
        '-o',
        'StrictHostKeyChecking=no',
        '-o',
        'UserKnownHostsFile=/dev/null',
        '-o',
        'LogLevel=ERROR',
        '{}@{}'.format(args.user, args.host),
    ]

    ssh_binary = os.environ.get(
        'PORTSEC_SSH_BINARY',
        '/usr/bin/ssh',
    )

    child = portsec_profile_pin.spawn(pexpect,
        ssh_binary,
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
        output_tail = (child.before or '')[-1200:]
        child.close(force=True)
        raise RuntimeError(
            'SSH не запросил пароль Huawei; '
            'состояние {}; вывод: {!r}'.format(
                login_state,
                output_tail,
            )
        )

    child.sendline(password)

    authentication_state = child.expect(
        [
            HUAWEI_PROMPT,
            r'(?i)permission denied',
            r'(?i)password:\s*',
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=25,
    )

    if authentication_state != 0:
        output_tail = (child.before or '')[-1200:]
        child.close(force=True)
        raise RuntimeError(
            'После пароля не получено приглашение Huawei; '
            'состояние {}; вывод: {!r}'.format(
                authentication_state,
                output_tail,
            )
        )

    return child


def main():
    parser = argparse.ArgumentParser(
        description=(
            'Точечное удаление sticky или безопасное переобучение '
            'всех sticky MAC на физическом Huawei-порту.'
        )
    )
    parser.add_argument('--vendor', required=True, choices=('huawei',))
    parser.add_argument('--action', required=True, choices=('remove_sticky', 'relearn_sticky'))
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
            'relearn_sticky_huawei'
            if args.action == 'relearn_sticky'
            else 'remove_sticky_huawei'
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

    password = sys.stdin.readline().rstrip('\r\n')
    child = None

    try:
        compact_mac = mac_key(args.mac)

        if len(compact_mac) != 12:
            raise ValueError(
                'Для действия требуется полный MAC из 12 символов.'
            )

        if not HUAWEI_PORT.match(args.port):
            raise ValueError(
                'Некорректный порт Huawei: {!r}'.format(args.port)
            )

        if not str(args.vlan).isdigit():
            raise ValueError('VLAN должен быть числом.')

        vlan = int(args.vlan)
        if vlan < 1 or vlan > 4094:
            raise ValueError('VLAN должен быть в диапазоне 1–4094.')

        if args.protected:
            raise ValueError(
                'Действие запрещено для protected-порта.'
            )

        if not password:
            raise ValueError('Пароль не передан в stdin.')

        if not PRECHECK_ADAPTER.is_file():
            raise RuntimeError(
                'Не найден precheck-адаптер: {}'.format(
                    PRECHECK_ADAPTER
                )
            )

        display_port = huawei_port_name(args.port)
        formatted_mac = format_mac(compact_mac)

        if args.action == 'relearn_sticky':
            execute_relearn_sticky(
                args,
                password,
                result,
                display_port,
                compact_mac,
                vlan,
            )
            return 0

        with tempfile.TemporaryDirectory(
            prefix='portsec-sticky-execute-'
        ) as temporary_directory:
            temporary = Path(temporary_directory)
            precheck_output = temporary / 'precheck.json'

            precheck_command = [
                sys.executable,
                str(PRECHECK_ADAPTER),
                '--vendor',
                'huawei',
                '--action',
                'remove_sticky',
                '--name',
                args.name,
                '--host',
                args.host,
                '--user',
                args.user,
                '--port',
                args.port,
                '--mac',
                formatted_mac,
                '--vlan',
                str(vlan),
                '--device-count',
                str(max(0, args.device_count)),
                '--output',
                str(precheck_output),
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

            child = connect_huawei(args, password)

            paging = 'screen-length 0 temporary'
            result['commands'][paging] = run_command(
                child,
                paging,
                timeout=15,
            )

            result['commands']['system-view'] = run_command(
                child,
                'system-view',
                timeout=15,
            )

            interface_command = 'interface ' + display_port
            result['commands'][interface_command] = run_command(
                child,
                interface_command,
                timeout=15,
            )

            remove_command = (
                'undo port-security mac-address sticky '
                + formatted_mac
                + ' vlan '
                + str(vlan)
            )
            result['planned_command'] = remove_command
            result['commands'][remove_command] = run_command(
                child,
                remove_command,
                timeout=30,
            )
            result['changed'] = True
            result['status'] = 'CHANGED_NOT_VERIFIED'

            result['commands']['return'] = run_command(
                child,
                'return',
                timeout=15,
            )

            verify_command = (
                'display mac-address sticky ' + display_port
            )
            verify_lines = run_command(
                child,
                verify_command,
                timeout=60,
            )
            result['commands'][verify_command] = verify_lines

            verify_entries = normalize_fdb(verify_lines)
            remaining = target_sticky_entries(
                verify_entries,
                compact_mac,
                vlan,
                args.port,
            )
            result['verification_entries'] = verify_entries

            if remaining:
                raise RuntimeError(
                    'После команды точная sticky-запись всё ещё найдена. '
                    'Конфигурация не сохранена.'
                )

            result['verified_before_save'] = True
            result['status'] = 'VERIFIED_NOT_SAVED'

            save_lines = save_configuration(child)
            result['commands']['save'] = save_lines
            result['saved'] = True
            result['status'] = 'SAVED_POSTCHECK_PENDING'

            # ACTIONS-12: Huawei local-only postcheck
            # Postcheck is deliberately performed on the SAME access switch
            # and the SAME physical port. There are no ARP/MAC-table queries
            # to a core switch and no dependency on any core device.
            postcheck_command = (
                'display mac-address sticky ' + display_port
            )
            postcheck_lines = run_command(
                child,
                postcheck_command,
                timeout=60,
            )
            result['postcheck'] = {
                'scope': 'local_access_switch',
                'command': postcheck_command,
                'lines': postcheck_lines,
            }

            final_entries = normalize_fdb(postcheck_lines)
            result['final_entries'] = final_entries
            final_remaining = target_sticky_entries(
                final_entries,
                compact_mac,
                vlan,
                args.port,
            )

            if final_remaining:
                raise RuntimeError(
                    'После save локальный postcheck на access-коммутаторе '
                    'снова обнаружил точную sticky-запись.'
                )

            result['postcheck_ok'] = True
            result['completed'] = True
            result['ok'] = True
            result['status'] = 'COMPLETED'
            result['message'] = (
                'Sticky-привязка удалена, отсутствие записи проверено, '
                'конфигурация сохранена; локальный postcheck на '
                'access-коммутаторе успешен.'
            )

            child.sendline('quit')
            child.expect(
                [pexpect.EOF, pexpect.TIMEOUT],
                timeout=5,
            )
            child = None

    except Exception as error:
        result['error'] = '{}: {}'.format(
            type(error).__name__,
            error,
        )

    finally:
        if child is not None and child.isalive():
            child.close(force=True)

        save_result(args.output, result)

    return 0 if result['ok'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
