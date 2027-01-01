#!/usr/bin/env python3

import portsec_profile_pin
import argparse
import json
import os
import re
import sys
from pathlib import Path

import pexpect

PROMPT = r"(?m)^[^\r\n]+[>#]\s*$"
INTERFACE_PATTERN = re.compile(
    r"^(?:"
    r"(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|"
    r"Eth|Ethernet|Po|Port-channel)"
    r"\d+(?:/\d+){0,2}"
    r")$",
    re.IGNORECASE,
)
CLI_ERROR_PATTERN = re.compile(
    r"(?i)(invalid input|incomplete command|ambiguous command|"
    r"unknown command|error:|permission denied)"
)


def clean_lines(text, command):
    text = (text or "").replace("\r", "")
    lines = [line.rstrip() for line in text.splitlines()]

    while lines and not lines[0].strip():
        lines.pop(0)

    if lines and lines[0].strip() == command:
        lines.pop(0)

    while lines and not lines[-1].strip():
        lines.pop()

    return lines


def save_result(path, data):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")

    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")

    os.chmod(temporary, 0o600)
    os.replace(temporary, destination)


def run_command(child, command, timeout=45):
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
        tail = (child.before or "")[-1500:]
        raise RuntimeError(
            "Команда {!r} не вернула приглашение Cisco; "
            "состояние {}; вывод: {!r}".format(command, state, tail)
        )

    return clean_lines(child.before, command)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Read-only Cisco Port Security probe. "
            "Конфигурационные команды не выполняются."
        )
    )
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--port", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    portsec_profile_pin.require_write(args.host)

    result = {
        "ok": False,
        "status": "ERROR",
        "operation": "cisco_portsec_read_only_probe",
        "read_only": True,
        "switch": args.name,
        "host": args.host,
        "user": args.user,
        "vendor": "cisco",
        "port": args.port,
        "commands": {},
        "command_errors": [],
    }

    child = None

    try:
        if not INTERFACE_PATTERN.fullmatch(args.port.strip()):
            raise ValueError(
                "Некорректное имя интерфейса Cisco: {!r}".format(args.port)
            )

        password = sys.stdin.readline().rstrip("\r\n")
        if not password:
            raise ValueError("Пароль не передан в stdin.")

        ssh_arguments = [
            "-tt",
            "-o", "ConnectTimeout=8",
            "-o", "KexAlgorithms=+diffie-hellman-group1-sha1",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-o", "Ciphers=+aes128-cbc",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "PubkeyAuthentication=no",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "{}@{}".format(args.user, args.host),
        ]

        child = portsec_profile_pin.spawn(pexpect,
            "/usr/bin/ssh",
            ssh_arguments,
            encoding="utf-8",
            codec_errors="replace",
            timeout=60,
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
                "SSH не запросил пароль или отказал до аутентификации; "
                "состояние {}".format(login_state)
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
            timeout=30,
        )
        if authentication_state != 0:
            tail = (child.before or "")[-1500:]
            raise RuntimeError(
                "После пароля не получено приглашение Cisco; "
                "состояние {}; вывод: {!r}".format(
                    authentication_state, tail
                )
            )

        port = args.port.strip()
        commands = [
            "terminal length 0",
            "show clock",
            "show privilege",
            "show version | include Cisco IOS|System image|Model number",
            "show port-security interface {}".format(port),
            "show port-security interface {} address".format(port),
            "show running-config interface {}".format(port),
            "show interfaces {} switchport".format(port),
            "show mac address-table interface {}".format(port),
            "show mac address-table static | include {}".format(port),
            "show mac address-table static | include Drop",
        ]

        for command in commands:
            lines = run_command(child, command)
            result["commands"][command] = lines

            joined = "\n".join(lines)
            if CLI_ERROR_PATTERN.search(joined):
                result["command_errors"].append(
                    {"command": command, "output": lines[-20:]}
                )

        result["status"] = (
            "READ_ONLY_COMPLETE_WITH_COMMAND_ERRORS"
            if result["command_errors"]
            else "READ_ONLY_COMPLETE"
        )
        result["ok"] = True
        result["message"] = (
            "Read-only проверка завершена. "
            "Команды изменения и сохранения не выполнялись."
        )

        child.sendline("exit")
        child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=10)

    except Exception as error:
        result["error"] = "{}: {}".format(type(error).__name__, error)

    finally:
        if child is not None and child.isalive():
            child.close(force=True)
        save_result(args.output, result)

    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
