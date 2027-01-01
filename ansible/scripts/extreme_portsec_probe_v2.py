#!/usr/bin/env python3

import portsec_profile_pin
import argparse
import getpass
import json
import os
import re
import sys
from pathlib import Path

import pexpect


PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[^\r\n]*[>#][ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)

MAC_PATTERN = re.compile(
    r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$",
    re.IGNORECASE,
)

PORT_PATTERN = re.compile(r"^(?:\d+:)?\d+$")

CLI_ERROR_PATTERN = re.compile(
    r"(?im)^\s*(?:"
    r"error:|"
    r"unknown command|"
    r"invalid input|"
    r"incomplete command|"
    r"syntax error"
    r")"
)


def save_result(path, data):
    output = Path(path)
    temporary = Path(str(output) + ".tmp")

    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(
            data,
            stream,
            ensure_ascii=False,
            indent=2,
        )
        stream.write("\n")

    os.chmod(str(temporary), 0o600)
    os.replace(str(temporary), str(output))


def mac_key(value):
    return re.sub(
        r"[^0-9a-f]",
        "",
        str(value).lower(),
    )


def format_mac(compact_mac):
    return ":".join(
        compact_mac[index:index + 2]
        for index in range(0, 12, 2)
    )


def clean_lines(text, command):
    text = str(text or "").replace("\r", "")
    lines = [line.rstrip() for line in text.splitlines()]

    while lines and not lines[0].strip():
        lines.pop(0)

    if lines and lines[0].strip() == command:
        lines.pop(0)

    while lines and not lines[-1].strip():
        lines.pop()

    return lines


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
        tail = str(child.before or "")[-2000:]
        raise RuntimeError(
            "Команда {!r} не вернула приглашение; "
            "состояние {}; вывод: {!r}".format(
                command,
                state,
                tail,
            )
        )

    lines = clean_lines(child.before, command)
    diagnostic = "\n".join(lines)

    if CLI_ERROR_PATTERN.search(diagnostic):
        raise RuntimeError(
            "ExtremeXOS отклонил команду {!r}: {!r}".format(
                command,
                diagnostic[-1200:],
            )
        )

    return lines


def run_optional(result, child, command, timeout=45):
    try:
        result["commands"][command] = run_command(
            child,
            command,
            timeout,
        )
    except Exception as error:
        result["command_errors"].append(
            {
                "command": command,
                "error": "{}: {}".format(
                    type(error).__name__,
                    error,
                ),
            }
        )


def parse_fdb_rows(lines, requested_mac):
    entries = []
    requested_key = mac_key(requested_mac)

    for line in lines:
        parts = str(line).split()

        if len(parts) < 5:
            continue

        if not MAC_PATTERN.match(parts[0]):
            continue

        if mac_key(parts[0]) != requested_key:
            continue

        vlan_token = parts[1]
        vlan_match = re.match(
            r"^(.*)\((\d+)\)$",
            vlan_token,
        )

        if vlan_match:
            vlan_name = vlan_match.group(1)
            vlan_id = vlan_match.group(2)
        else:
            vlan_name = vlan_token
            vlan_id = ""

        age = parts[2]
        flags_tokens = parts[3:-1]
        flags = "".join(flags_tokens)
        destination = parts[-1]

        entries.append(
            {
                "mac": parts[0].lower(),
                "vlan_token": vlan_token,
                "vlan_name": vlan_name,
                "vlan_id": vlan_id,
                "age": age,
                "flags": flags,
                "is_blackhole": (
                    "b" in flags
                    or "B" in flags
                    or destination.lower() == "blackhole"
                ),
                "is_permanent": "p" in flags,
                "is_static": "s" in flags,
                "is_lockdown": (
                    "l" in flags
                    or "L" in flags
                ),
                "destination": destination,
                "physical_port": (
                    destination
                    if PORT_PATTERN.match(destination)
                    else ""
                ),
                "raw": str(line),
            }
        )

    return entries


def get_password():
    if sys.stdin.isatty():
        return getpass.getpass(
            "Пароль Extreme для SSH: "
        ).rstrip("\r\n")

    return sys.stdin.readline().rstrip("\r\n")


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Read-only probe ExtremeXOS для подготовки "
            "точечного PortSec/FDB-действия."
        )
    )
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--mac", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    portsec_profile_pin.require_write(args.host)

    result = {
        "ok": False,
        "status": "ERROR",
        "operation": "extreme_portsec_read_only_probe_v2",
        "read_only": True,
        "switch": args.name,
        "host": args.host,
        "user": args.user,
        "vendor": "extreme",
        "requested_mac": args.mac,
        "commands": {},
        "command_errors": [],
    }

    child = None

    try:
        compact_mac = mac_key(args.mac)

        if len(compact_mac) != 12:
            raise ValueError(
                "Для probe требуется полный MAC из 12 символов."
            )

        formatted_mac = format_mac(compact_mac)
        password = get_password()

        if not password:
            raise ValueError(
                "Пароль не введён."
            )

        ssh_arguments = [
            "-tt",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "HostKeyAlgorithms=+ssh-rsa",
            "-o",
            "PreferredAuthentications=password,keyboard-interactive",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "{}@{}".format(args.user, args.host),
        ]

        child = portsec_profile_pin.spawn(pexpect,
            os.environ.get(
                "PORTSEC_SSH_BINARY",
                "/usr/bin/ssh",
            ),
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
            raise RuntimeError(
                "SSH не запросил пароль Extreme; состояние {}.".format(
                    login_state
                )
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
            raise RuntimeError(
                "После пароля не получено приглашение ExtremeXOS; "
                "состояние {}.".format(authentication_state)
            )

        result["initial_prompt"] = str(child.after or "").strip()

        run_optional(
            result,
            child,
            "disable clipaging",
            timeout=15,
        )
        run_optional(
            result,
            child,
            "show switch",
            timeout=45,
        )
        run_optional(
            result,
            child,
            "show version",
            timeout=45,
        )

        fdb_command = "show fdb " + formatted_mac
        run_optional(
            result,
            child,
            fdb_command,
            timeout=60,
        )
        run_optional(
            result,
            child,
            "show fdb blackhole",
            timeout=60,
        )
        run_optional(
            result,
            child,
            "show vlan",
            timeout=60,
        )
        run_optional(
            result,
            child,
            "show configuration",
            timeout=240,
        )

        target_lines = result["commands"].get(
            fdb_command,
            [],
        )
        entries = parse_fdb_rows(
            target_lines,
            formatted_mac,
        )
        result["target_entries"] = entries

        ports = []
        vlans = []

        for entry in entries:
            port = entry.get("physical_port", "")
            vlan_name = entry.get("vlan_name", "")

            if port and port not in ports:
                ports.append(port)

            if vlan_name and vlan_name not in vlans:
                vlans.append(vlan_name)

        result["candidate_ports"] = ports
        result["candidate_vlans"] = vlans

        for port in ports:
            run_optional(
                result,
                child,
                "show fdb ports " + port,
                timeout=60,
            )
            run_optional(
                result,
                child,
                "show ports {} info detail".format(port),
                timeout=60,
            )

        for vlan_name in vlans:
            run_optional(
                result,
                child,
                "show vlan " + vlan_name,
                timeout=60,
            )
            run_optional(
                result,
                child,
                "show vlan {} security".format(vlan_name),
                timeout=60,
            )

        configuration_lines = result["commands"].get(
            "show configuration",
            [],
        )

        evidence = []
        seen_evidence = set()
        target_mac_text = formatted_mac.lower()
        target_vlan_names = {
            str(value).lower()
            for value in vlans
            if str(value).strip()
        }
        target_ports = {
            str(value)
            for value in ports
            if str(value).strip()
        }
        security_keywords = (
            "lock-learning",
            "unlock-learning",
            "lockdown",
            "create fdb",
            "delete fdb",
            "network-login",
            "mac-security",
            "security",
        )

        for line_number, line in enumerate(
            configuration_lines,
            start=1,
        ):
            value = str(line)
            lower = value.lower()
            exact_mac = target_mac_text in lower
            security_line = any(
                keyword in lower
                for keyword in security_keywords
            )
            vlan_line = any(
                vlan_name in lower
                for vlan_name in target_vlan_names
            )
            port_line = any(
                re.search(
                    r"(?<!\d){}(?!\d)".format(
                        re.escape(port)
                    ),
                    value,
                )
                for port in target_ports
            )

            if (
                exact_mac
                or security_line
                or (vlan_line and port_line)
            ):
                identity = (line_number, value)
                if identity in seen_evidence:
                    continue
                seen_evidence.add(identity)
                evidence.append(
                    {
                        "line_number": line_number,
                        "line": value,
                        "matched_exact_mac": exact_mac,
                        "matched_security_keyword": security_line,
                        "matched_vlan_and_port": (
                            vlan_line and port_line
                        ),
                    }
                )

        result["configuration_evidence"] = evidence

        result["ok"] = True
        result["status"] = "READ_ONLY_COMPLETE"
        result["message"] = (
            "Read-only ExtremeXOS probe v2 завершён. "
            "Команды изменения, удаления и сохранения не выполнялись."
        )

        child.sendline("quit")
        child.expect(
            [pexpect.EOF, pexpect.TIMEOUT],
            timeout=5,
        )
        child = None

    except Exception as error:
        result["error"] = "{}: {}".format(
            type(error).__name__,
            error,
        )

    finally:
        if child is not None and child.isalive():
            child.close(force=True)

        save_result(args.output, result)

    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
