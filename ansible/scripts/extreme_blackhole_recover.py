#!/usr/bin/env python3

import portsec_profile_pin
import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

import pexpect

ADAPTER_VERSION = "recover-parser-1.3"

PROMPT = (
    r"(?m)^\r*[^\r\n]*[>#][ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)
MAC_PATTERN = re.compile(
    r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$",
    re.IGNORECASE,
)
PORT_PATTERN = re.compile(r"^(?:\d+:)?\d+$")
CLI_ERROR_PATTERN = re.compile(
    r"(?im)^\s*(?:error:|unknown command|invalid input|"
    r"incomplete command|syntax error|%% invalid)"
)
SAVE_CONFIRM_PATTERN = re.compile(
    r"(?i)(?:do you want to save configuration[^\r\n]*"
    r"\(y\s*(?:or|/)\s*n\)|"
    r"do you want to save configuration[^\r\n]*\(y/N\)|"
    r"overwrite it\?\s*\(y/N\))\s*$"
)
SAVE_SUCCESS_PATTERN = re.compile(
    r"(?i)(?:configuration saved[^\r\n]*successfully|"
    r"saving configuration[^\r\n]*done!)"
)
LOCK_CONFIG_PATTERN = re.compile(
    r"(?i)^\s*configure\s+ports?\s+(\S+)\s+"
    r"vlan\s+(\S+)\s+lock-learning\s*$"
)
ADMIN_DISABLED_PATTERN = re.compile(
    r"(?i)(?:admin(?:istrative)?\s+(?:state|status)\s*[:=]?\s*disabled|"
    r"port\s+state\s*[:=]?\s*disabled)"
)
ANSI_ESCAPE_PATTERN = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-_])"
)
SECURITY_ROW_PATTERN = re.compile(
    r"^\s*((?:\d+:)?\d+)\s+\S+\s+(Locked|Unlocked)\b",
    re.IGNORECASE,
)


def save_result(path, data):
    temporary = str(path) + ".tmp"
    with open(temporary, "w", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def mac_key(value):
    return re.sub(r"[^0-9a-f]", "", str(value).lower())


def format_mac(compact_mac):
    return ":".join(
        compact_mac[index:index + 2]
        for index in range(0, 12, 2)
    )


def clean_lines(text, command):
    text = str(text or "").replace("\r", "")
    text = ANSI_ESCAPE_PATTERN.sub("", text)
    lines = [line.rstrip() for line in text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].strip() == command:
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def parse_fdb(lines):
    entries = []
    for line in lines:
        parts = str(line).split()
        if len(parts) < 5 or not MAC_PATTERN.match(parts[0]):
            continue

        vlan_match = re.match(r"^(.*)\((\d+)\)$", parts[1])
        if not vlan_match:
            continue

        port = parts[-1]
        if not PORT_PATTERN.match(port):
            continue

        flags = "".join(parts[3:-1])
        flags_lower = flags.lower()
        entries.append(
            {
                "mac": parts[0].lower(),
                "vlan_name": vlan_match.group(1),
                "vlan": vlan_match.group(2),
                "flags": flags,
                "is_blackhole": "b" in flags_lower,
                "is_lockdown": "l" in flags_lower,
                "is_dynamic": "d" in flags_lower,
                "is_static": "s" in flags_lower,
                "is_permanent": "p" in flags_lower,
                "port": port,
                "raw": str(line),
            }
        )
    return entries


def entry_identity(entry):
    return (
        mac_key(entry.get("mac", "")),
        str(entry.get("vlan", "")),
        str(entry.get("port", "")).lower(),
    )


def target_entries(entries, compact_mac, vlan, port):
    return [
        entry
        for entry in entries
        if mac_key(entry.get("mac", "")) == compact_mac
        and str(entry.get("vlan", "")) == str(vlan)
        and str(entry.get("port", "")).lower() == str(port).lower()
    ]


def port_token_contains(port_expression, port):
    expression = str(port_expression).strip()
    wanted = str(port).strip().lower()
    for token in expression.split(","):
        token = token.strip().lower()
        if token == wanted:
            return True
        range_match = re.fullmatch(
            r"((?:\d+:)?\d+)-((?:\d+:)?\d+)", token
        )
        if not range_match:
            continue
        start, end = range_match.groups()
        if ":" in start or ":" in end or ":" in wanted:
            continue
        if start.isdigit() and end.isdigit() and wanted.isdigit():
            if int(start) <= int(wanted) <= int(end):
                return True
    return False


def lock_config_matches(lines, port, vlan, vlan_name):
    matches = []
    expected_vlan_values = {
        str(vlan).strip().lower(),
        str(vlan_name).strip().lower(),
    }
    for raw_line in lines:
        clean_line = ANSI_ESCAPE_PATTERN.sub("", str(raw_line)).strip()
        match = LOCK_CONFIG_PATTERN.match(clean_line)
        if not match:
            continue
        port_expression, vlan_expression = match.groups()
        if not port_token_contains(port_expression, port):
            continue
        if vlan_expression.strip().lower() not in expected_vlan_values:
            continue
        matches.append(clean_line)
    return matches



def security_port_states(lines, port):
    wanted = str(port).strip().lower()
    states = set()
    for raw_line in lines:
        clean_line = ANSI_ESCAPE_PATTERN.sub("", str(raw_line))
        match = SECURITY_ROW_PATTERN.match(clean_line)
        if not match:
            continue
        row_port, state = match.groups()
        if row_port.strip().lower() != wanted:
            continue
        states.add(state.lower())
    return states


def security_confirms_lock(lines, port):
    return security_port_states(lines, port) == {"locked"}


def security_confirms_unlocked(lines, port):
    return security_port_states(lines, port) == {"unlocked"}

def run_command(child, command, timeout):
    child.sendline(command)
    state = child.expect(
        [
            PROMPT,
            r"(?i)permission denied",
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=timeout,
    )
    if state != 0:
        tail = str(child.before or "")[-2200:]
        raise RuntimeError(
            "Команда {!r} не вернула приглашение; "
            "состояние {}; вывод: {!r}".format(command, state, tail)
        )

    lines = clean_lines(child.before, command)
    diagnostic = "\n".join(lines)
    if CLI_ERROR_PATTERN.search(diagnostic):
        raise RuntimeError(
            "ExtremeXOS отклонил команду {!r}: {!r}".format(
                command,
                diagnostic[-1800:],
            )
        )
    return lines


def save_configuration(child):
    child.sendline("save configuration")
    transcript = []
    confirmed = False
    saved = False

    for _ in range(12):
        state = child.expect(
            [
                SAVE_CONFIRM_PATTERN,
                SAVE_SUCCESS_PATTERN,
                PROMPT,
                r"(?i)permission denied",
                pexpect.EOF,
                pexpect.TIMEOUT,
            ],
            timeout=240,
        )
        transcript.append(str(child.before or ""))
        if state <= 2:
            transcript.append(str(child.after or ""))
        combined = "".join(transcript)

        if state == 0:
            if confirmed:
                raise RuntimeError(
                    "Extreme повторно запросил подтверждение save."
                )
            child.sendline("y")
            confirmed = True
            continue
        if state == 1:
            saved = True
            continue
        if state == 2:
            if saved or SAVE_SUCCESS_PATTERN.search(combined):
                return clean_lines(combined, "save configuration")
            raise RuntimeError(
                "Extreme вернул приглашение без подтверждения "
                "успешного сохранения: {!r}".format(combined[-2000:])
            )
        if state == 3:
            raise RuntimeError("Permission denied во время save.")
        if state == 4:
            raise RuntimeError("SSH-сессия закрылась во время save.")
        raise RuntimeError(
            "Тайм-аут сохранения Extreme: {!r}".format(combined[-2000:])
        )
    raise RuntimeError("Не удалось завершить save однозначно.")


def connect_extreme(args, password):
    ssh_arguments = [
        "-tt",
        "-o", "ConnectTimeout=8",
        "-o", "HostKeyAlgorithms=+ssh-rsa",
        "-o", "PreferredAuthentications=password,keyboard-interactive",
        "-o", "PubkeyAuthentication=no",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "{}@{}".format(args.user, args.host),
    ]
    child = portsec_profile_pin.spawn(pexpect,
        os.environ.get("PORTSEC_SSH_BINARY", "/usr/bin/ssh"),
        ssh_arguments,
        encoding="utf-8",
        codec_errors="replace",
        timeout=30,
    )
    child.delaybeforesend = 0.05

    login_state = child.expect(
        [
            r"(?i)password:\s*",
            r"(?i)permission denied",
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=20,
    )
    if login_state != 0:
        tail = str(child.before or "")[-1400:]
        child.close(force=True)
        raise RuntimeError(
            "SSH не запросил пароль Extreme; "
            "состояние {}; вывод: {!r}".format(login_state, tail)
        )

    child.sendline(password)
    authentication_state = child.expect(
        [
            PROMPT,
            r"(?i)permission denied",
            r"(?i)password:\s*",
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=25,
    )
    if authentication_state != 0:
        tail = str(child.before or "")[-1400:]
        child.close(force=True)
        raise RuntimeError(
            "После пароля не получено приглашение ExtremeXOS; "
            "состояние {}; вывод: {!r}".format(
                authentication_state,
                tail,
            )
        )
    return child


def collect_state(
    child,
    formatted_mac,
    port,
    vlan,
    vlan_name="",
):
    commands = {
        "target": "show fdb " + formatted_mac,
        "port": "show fdb ports " + str(port),
        "port_info": "show ports {} info detail".format(port),
    }
    outputs = {}
    for key, command in commands.items():
        outputs[key] = run_command(child, command, timeout=90)

    target_fdb = parse_fdb(outputs["target"])
    port_fdb = parse_fdb(outputs["port"])

    resolved_vlan_name = str(vlan_name or "").strip()
    if not resolved_vlan_name:
        compact_mac = mac_key(formatted_mac)
        matching_names = {
            entry["vlan_name"]
            for entry in target_entries(
                target_fdb,
                compact_mac,
                vlan,
                port,
            )
            if entry.get("vlan_name")
        }
        if len(matching_names) != 1:
            raise RuntimeError(
                "Не удалось однозначно определить имя VLAN по точной "
                "MAC/VLAN/порт записи: {}".format(
                    sorted(matching_names)
                )
            )
        resolved_vlan_name = next(iter(matching_names))

    commands["config"] = (
        'show configuration | include ignore-case "lock-learning"'
    )
    commands["security"] = "show vlan {} security".format(
        resolved_vlan_name
    )
    outputs["config"] = run_command(
        child, commands["config"], timeout=120
    )
    outputs["security"] = run_command(
        child, commands["security"], timeout=120
    )

    return {
        "command_names": commands,
        "outputs": outputs,
        "target_entries": target_fdb,
        "port_entries": port_fdb,
        "resolved_vlan_name": resolved_vlan_name,
    }

def validate_precheck(state, compact_mac, vlan, port):
    matches = target_entries(
        state["target_entries"], compact_mac, vlan, port
    )
    blackholes = [entry for entry in matches if entry["is_blackhole"]]
    if len(blackholes) != 1:
        raise ValueError(
            "Точная Extreme blackhole MAC/VLAN/порт не найдена "
            "либо найдена неоднозначно: {}".format(len(blackholes))
        )

    target = blackholes[0]
    vlan_name = target["vlan_name"]
    config_matches = lock_config_matches(
        state["outputs"]["config"], port, vlan, vlan_name
    )
    security_states = security_port_states(
        state["outputs"]["security"], port
    )
    security_evidence = security_states == {"locked"}
    if len(security_states) > 1:
        raise ValueError(
            "Show vlan security вернул неоднозначное состояние порта: "
            "{}".format(sorted(security_states))
        )
    if len(config_matches) > 1:
        raise ValueError(
            "Lock-learning в show configuration fdb найден неоднозначно: "
            "{}".format(len(config_matches))
        )
    if not config_matches and not security_evidence:
        raise ValueError(
            "Не подтверждён lock-learning целевой пары порт/VLAN ни "
            "через show configuration fdb, ни через show vlan security."
        )

    port_information = "\n".join(state["outputs"]["port_info"])
    if ADMIN_DISABLED_PATTERN.search(port_information):
        raise ValueError(
            "Порт уже административно отключён. Автоматическое действие "
            "запрещено."
        )

    neighbor_lockdowns = [
        entry
        for entry in state["port_entries"]
        if entry["is_lockdown"]
        and not entry["is_blackhole"]
        and entry_identity(entry) != entry_identity(target)
    ]
    port_blackholes = [
        entry for entry in state["port_entries"] if entry["is_blackhole"]
    ]
    return {
        "target": target,
        "vlan_name": vlan_name,
        "lock_config_line": (
            config_matches[0] if config_matches else ""
        ),
        "lock_evidence_source": (
            "show configuration fdb"
            if config_matches
            else "show vlan security"
        ),
        "neighbor_lockdowns": neighbor_lockdowns,
        "port_blackholes": port_blackholes,
    }


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Восстановление одной Extreme blackhole MAC: unlock-learning, "
            "bounce физического порта, повторное обучение, lock-learning, "
            "verify и save."
        )
    )
    parser.add_argument("--vendor", required=True, choices=("extreme",))
    parser.add_argument(
        "--action", required=True, choices=("recover_blackhole",)
    )
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--port", required=True)
    parser.add_argument("--mac", required=True)
    parser.add_argument("--vlan", required=True)
    parser.add_argument("--device-count", type=int, default=0)
    parser.add_argument("--protected", action="store_true")
    parser.add_argument("--precheck-only", action="store_true")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    portsec_profile_pin.require_write(args.host)

    result = {
        "ok": False,
        "ready": False,
        "completed": False,
        "changed": False,
        "port_bounced": False,
        "relocked": False,
        "verified_before_save": False,
        "saved": False,
        "postcheck_ok": False,
        "dry_run": bool(args.precheck_only),
        "operation": "recover_blackhole_extreme",
        "status": "ERROR",
        "switch": args.name,
        "host": args.host,
        "user": args.user,
        "vendor": args.vendor,
        "action": args.action,
        "port": args.port,
        "mac": args.mac,
        "vlan": str(args.vlan),
        "commands": {},
        "rollback_attempted": False,
    }

    password = sys.stdin.readline().rstrip("\r\n")
    child = None
    port_disabled = False
    target_unlocked = False
    vlan_name = ""

    try:
        compact_mac = mac_key(args.mac)
        if len(compact_mac) != 12:
            raise ValueError(
                "Для действия требуется полный MAC из 12 символов."
            )
        if not PORT_PATTERN.match(str(args.port)):
            raise ValueError(
                "Некорректный порт Extreme: {!r}".format(args.port)
            )
        if not str(args.vlan).isdigit():
            raise ValueError("VLAN должен быть числом.")
        vlan = int(args.vlan)
        if vlan < 1 or vlan > 4094:
            raise ValueError("VLAN должен быть в диапазоне 1–4094.")
        if args.protected:
            raise ValueError("Действие запрещено для protected-порта.")
        if not password:
            raise ValueError("Пароль не передан в stdin.")

        formatted_mac = format_mac(compact_mac)
        child = connect_extreme(args, password)
        result["commands"]["disable clipaging"] = run_command(
            child, "disable clipaging", timeout=15
        )

        before = collect_state(child, formatted_mac, args.port, vlan)
        result["commands_before"] = before["outputs"]
        precheck = validate_precheck(
            before, compact_mac, vlan, args.port
        )
        vlan_name = precheck["vlan_name"]
        if before.get("resolved_vlan_name") != vlan_name:
            raise RuntimeError(
                "Имя VLAN из FDB и collect_state не совпало."
            )
        result["vlan_name"] = vlan_name
        result["matched_entry"] = precheck["target"]
        result["matched_config_line"] = precheck["lock_config_line"]
        result["lock_evidence_source"] = precheck[
            "lock_evidence_source"
        ]
        result["neighbor_lockdowns_before"] = (
            precheck["neighbor_lockdowns"]
        )
        result["blackholes_on_port_before"] = precheck["port_blackholes"]

        unlock_command = (
            "configure port {} vlan {} unlock-learning".format(
                args.port, vlan
            )
        )
        disable_command = "disable port {}".format(args.port)
        enable_command = "enable port {}".format(args.port)
        lock_command = "configure port {} vlan {} lock-learning".format(
            args.port, vlan
        )
        result["planned_commands"] = [
            unlock_command,
            disable_command,
            "wait 3 seconds",
            enable_command,
            "wait for exact dynamic MAC on port/VLAN (up to 90 seconds)",
            lock_command,
            "verify exact lockdown + no target blackhole + neighbors",
            "save configuration",
            "repeat postcheck",
        ]
        result["warning"] = (
            "Физический порт {} будет кратковременно отключён. "
            "Все VLAN на этом порту временно потеряют линк. "
            "Inline power / PoE не отключается.".format(args.port)
        )
        result["status"] = "READY"
        result["ready"] = True
        result["ok"] = True

        if args.precheck_only:
            result["message"] = (
                "Live-precheck успешен. Команды изменения, bounce порта "
                "и save не выполнялись."
            )
            return_code = 0
        else:
            result["ok"] = False
            result["ready"] = False
            result["commands"][unlock_command] = run_command(
                child, unlock_command, timeout=30
            )
            target_unlocked = True
            result["changed"] = True
            result["status"] = "UNLOCKED"

            unlocked_state = collect_state(
                child,
                formatted_mac,
                args.port,
                vlan,
                vlan_name,
            )
            result["commands_after_unlock"] = unlocked_state["outputs"]
            remaining_blackhole = [
                entry
                for entry in target_entries(
                    unlocked_state["target_entries"],
                    compact_mac,
                    vlan,
                    args.port,
                )
                if entry["is_blackhole"]
            ]
            if remaining_blackhole:
                raise RuntimeError(
                    "После unlock-learning целевой MAC всё ещё в Blackhole."
                )
            remaining_lock_config = lock_config_matches(
                unlocked_state["outputs"]["config"],
                args.port,
                vlan,
                vlan_name,
            )
            unlocked_security_states = security_port_states(
                unlocked_state["outputs"]["security"],
                args.port,
            )
            remaining_security_lock = (
                unlocked_security_states == {"locked"}
            )
            explicit_security_unlocked = (
                unlocked_security_states == {"unlocked"}
            )
            if len(unlocked_security_states) > 1:
                raise RuntimeError(
                    "После unlock-learning show vlan security вернул "
                    "неоднозначное состояние: {}".format(
                        sorted(unlocked_security_states)
                    )
                )
            if remaining_lock_config or remaining_security_lock:
                raise RuntimeError(
                    "После unlock-learning целевая пара порт/VLAN всё "
                    "ещё отображается как locked."
                )
            if not explicit_security_unlocked:
                raise RuntimeError(
                    "После unlock-learning не подтверждено явное состояние "
                    "Unlocked для точного порта в show vlan security."
                )
            result["unlock_security_confirmed"] = True

            result["commands"][disable_command] = run_command(
                child, disable_command, timeout=30
            )
            port_disabled = True
            time.sleep(3)
            result["commands"][enable_command] = run_command(
                child, enable_command, timeout=30
            )
            port_disabled = False
            result["port_bounced"] = True
            result["status"] = "PORT_ENABLED_WAITING_FOR_MAC"

            learned_target = None
            poll_history = []
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                lines = run_command(
                    child, "show fdb " + formatted_mac, timeout=60
                )
                entries = parse_fdb(lines)
                exact = target_entries(
                    entries, compact_mac, vlan, args.port
                )
                poll_history.append(
                    {
                        "time": int(time.time()),
                        "entries": exact,
                    }
                )
                blackhole_exact = [
                    entry for entry in exact if entry["is_blackhole"]
                ]
                if blackhole_exact:
                    raise RuntimeError(
                        "После enable целевой MAC снова попал в Blackhole."
                    )
                dynamic_exact = [
                    entry for entry in exact if entry["is_dynamic"]
                ]
                if len(dynamic_exact) == 1:
                    learned_target = dynamic_exact[0]
                    break
                time.sleep(3)

            result["learning_poll"] = poll_history
            if learned_target is None:
                raise RuntimeError(
                    "За 90 секунд целевой MAC не обучился динамически "
                    "на точной паре порт/VLAN."
                )
            result["dynamic_entry_before_lock"] = learned_target

            before_lock_port = run_command(
                child,
                "show fdb ports " + args.port,
                timeout=90,
            )
            before_lock_entries = parse_fdb(before_lock_port)
            neighbor_before_identities = {
                entry_identity(entry)
                for entry in precheck["neighbor_lockdowns"]
            }
            current_neighbor_identities = {
                entry_identity(entry)
                for entry in before_lock_entries
                if entry["is_lockdown"] and not entry["is_blackhole"]
            }
            missing_before_lock = sorted(
                neighbor_before_identities - current_neighbor_identities
            )
            result["missing_neighbors_before_lock"] = missing_before_lock
            if missing_before_lock:
                raise RuntimeError(
                    "После bounce исчезла посторонняя lockdown-запись "
                    "другого VLAN."
                )

            result["commands"][lock_command] = run_command(
                child, lock_command, timeout=30
            )
            target_unlocked = False
            result["relocked"] = True
            result["status"] = "RELOCKED_VERIFYING"

            verified = collect_state(
                child,
                formatted_mac,
                args.port,
                vlan,
                vlan_name,
            )
            result["commands_verified"] = verified["outputs"]
            exact_verified = target_entries(
                verified["target_entries"],
                compact_mac,
                vlan,
                args.port,
            )
            lockdown_verified = [
                entry
                for entry in exact_verified
                if entry["is_lockdown"] and not entry["is_blackhole"]
            ]
            if len(lockdown_verified) != 1:
                raise RuntimeError(
                    "После lock-learning точная lockdown-запись не "
                    "подтверждена однозначно."
                )
            if any(entry["is_blackhole"] for entry in exact_verified):
                raise RuntimeError(
                    "После lock-learning целевой MAC обнаружен в Blackhole."
                )
            final_lock_config = lock_config_matches(
                verified["outputs"]["config"],
                args.port,
                vlan,
                vlan_name,
            )
            final_security_lock = security_confirms_lock(
                verified["outputs"]["security"],
                args.port,
            )
            if len(final_lock_config) > 1:
                raise RuntimeError(
                    "После lock-learning конфигурация неоднозначна."
                )
            if not final_lock_config and not final_security_lock:
                raise RuntimeError(
                    "После lock-learning режим не подтверждён show "
                    "configuration fdb / show vlan security."
                )

            verified_neighbor_identities = {
                entry_identity(entry)
                for entry in verified["port_entries"]
                if entry["is_lockdown"] and not entry["is_blackhole"]
            }
            missing_neighbors = sorted(
                neighbor_before_identities - verified_neighbor_identities
            )
            result["missing_neighbor_lockdowns"] = missing_neighbors
            if missing_neighbors:
                raise RuntimeError(
                    "После восстановления отсутствует посторонняя "
                    "lockdown-запись другого VLAN."
                )

            before_blackhole_identities = {
                entry_identity(entry)
                for entry in precheck["port_blackholes"]
                if entry_identity(entry)
                != entry_identity(precheck["target"])
            }
            verified_blackhole_identities = {
                entry_identity(entry)
                for entry in verified["port_entries"]
                if entry["is_blackhole"]
            }
            new_blackholes = sorted(
                verified_blackhole_identities - before_blackhole_identities
            )
            result["new_blackholes_on_port"] = new_blackholes
            if new_blackholes:
                raise RuntimeError(
                    "После операции на физическом порту появились новые "
                    "Blackhole-записи."
                )

            result["final_entry_before_save"] = lockdown_verified[0]
            result["verified_before_save"] = True
            result["status"] = "VERIFIED_NOT_SAVED"
            result["commands"]["save configuration"] = save_configuration(
                child
            )
            result["saved"] = True
            result["status"] = "SAVED_POSTCHECK_PENDING"

            postcheck = collect_state(
                child,
                formatted_mac,
                args.port,
                vlan,
                vlan_name,
            )
            result["commands_postcheck"] = postcheck["outputs"]
            post_exact = target_entries(
                postcheck["target_entries"],
                compact_mac,
                vlan,
                args.port,
            )
            post_lockdown = [
                entry
                for entry in post_exact
                if entry["is_lockdown"] and not entry["is_blackhole"]
            ]
            if len(post_lockdown) != 1:
                raise RuntimeError(
                    "После save повторный post-check не подтвердил "
                    "целевую lockdown-запись."
                )
            post_config_lock = lock_config_matches(
                postcheck["outputs"]["config"],
                args.port,
                vlan,
                vlan_name,
            )
            post_security_lock = security_confirms_lock(
                postcheck["outputs"]["security"],
                args.port,
            )
            if len(post_config_lock) > 1 or (
                not post_config_lock and not post_security_lock
            ):
                raise RuntimeError(
                    "После save post-check не подтвердил lock-learning."
                )
            post_neighbor_identities = {
                entry_identity(entry)
                for entry in postcheck["port_entries"]
                if entry["is_lockdown"] and not entry["is_blackhole"]
            }
            if neighbor_before_identities - post_neighbor_identities:
                raise RuntimeError(
                    "После save post-check не подтвердил соседние "
                    "lockdown-записи."
                )
            if any(
                entry["is_blackhole"]
                and entry_identity(entry) == entry_identity(post_lockdown[0])
                for entry in postcheck["port_entries"]
            ):
                raise RuntimeError(
                    "После save целевой MAC снова обнаружен в Blackhole."
                )

            result["final_entries"] = postcheck["port_entries"]
            result["postcheck_ok"] = True
            result["completed"] = True
            result["ok"] = True
            result["status"] = "COMPLETED"
            result["message"] = (
                "MAC восстановлен из Blackhole, физический порт "
                "перезапущен без отключения PoE, lockdown возвращён, "
                "соседние записи проверены, конфигурация сохранена."
            )
            return_code = 0

    except Exception as error:
        result["error"] = "{}: {}".format(type(error).__name__, error)
        return_code = 2
        if child is not None and child.isalive() and not args.precheck_only:
            result["rollback_attempted"] = True
            rollback = []
            try:
                if port_disabled:
                    rollback_command = "enable port {}".format(args.port)
                    run_command(child, rollback_command, timeout=30)
                    rollback.append(rollback_command + ": OK")
                    port_disabled = False
            except Exception as rollback_error:
                rollback.append(
                    "enable port: ERROR {}".format(rollback_error)
                )
            try:
                if target_unlocked and vlan_name:
                    rollback_command = (
                        "configure port {} vlan {} lock-learning".format(
                            args.port, args.vlan
                        )
                    )
                    run_command(child, rollback_command, timeout=30)
                    rollback.append(rollback_command + ": OK")
                    target_unlocked = False
                    result["relocked"] = True
            except Exception as rollback_error:
                rollback.append(
                    "lock-learning: ERROR {}".format(rollback_error)
                )
            result["rollback_result"] = rollback
            result["rollback_saved"] = False

    finally:
        if child is not None and child.isalive():
            child.close(force=True)
        save_result(args.output, result)

    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
