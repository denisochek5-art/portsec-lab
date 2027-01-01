#!/usr/bin/env python3

import portsec_profile_pin
import argparse
import json
import os
import re
import sys

import pexpect

from portsec_cli.huawei_ports import HUAWEI_ANY_PORT, huawei_config_name


CISCO_PROMPT = r"(?m)^[^\r\n]+[>#]\s*$"

EXTREME_PROMPT = (
    r"(?m)^\r*[^\r\n]*[>#][ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)

HUAWEI_PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"(?:<[^>\r\n]+>|\[[^\]\r\n]+\])"
    r"[ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)

CISCO_PORT = re.compile(
    r"^(?:Fa|Gi|Te|Eth|Po|Port-channel)"
    r"\d+(?:/\d+){0,2}$",
    re.IGNORECASE,
)

EXTREME_PORT = re.compile(
    r"^(?:\d+:)?\d+$",
)

HUAWEI_PORT = HUAWEI_ANY_PORT

CLI_ERROR_PATTERNS = {
    "cisco": re.compile(
        r"(?im)^\s*%\s*(?:"
        r"invalid input|"
        r"incomplete command|"
        r"ambiguous command|"
        r"unknown command"
        r")"
    ),
    "extreme": re.compile(
        r"(?im)^\s*(?:"
        r"error:|"
        r"invalid input|"
        r"unrecognized command|"
        r"unknown command"
        r")"
    ),
    "huawei": re.compile(
        r"(?im)^\s*(?:"
        r"error:|"
        r"unrecognized command|"
        r"wrong parameter|"
        r"incomplete command|"
        r"too many parameters"
        r")"
    ),
}


def clean_lines(text, command):
    text = text.replace("\r", "")
    lines = [
        line.rstrip()
        for line in text.splitlines()
    ]

    while lines and not lines[0].strip():
        lines.pop(0)

    if lines and lines[0].strip() == command:
        lines.pop(0)

    while lines and not lines[-1].strip():
        lines.pop()

    return lines


def save_result(path, data):
    temporary = path + ".tmp"

    with open(
        temporary,
        "w",
        encoding="utf-8",
    ) as stream:
        json.dump(
            data,
            stream,
            ensure_ascii=False,
            indent=2,
        )
        stream.write("\n")

    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def huawei_port_name(port):
    return huawei_config_name(port, allow_trunk=True)


def vendor_profile(vendor, port):
    if vendor == "cisco":
        if not CISCO_PORT.match(port):
            raise ValueError(
                "Некорректный порт Cisco: {!r}".format(
                    port
                )
            )

        return {
            "prompt": CISCO_PROMPT,
            "paging": "terminal length 0",
            "commands": (
                "show interfaces {}".format(port),
                "show interfaces {} switchport".format(
                    port
                ),
            ),
            "ssh": (
                "-o",
                (
                    "KexAlgorithms="
                    "+diffie-hellman-group1-sha1"
                ),
                "-o",
                "HostKeyAlgorithms=+ssh-rsa",
                "-o",
                "Ciphers=+aes128-cbc",
            ),
            "exit": "exit",
        }

    if vendor == "extreme":
        if not EXTREME_PORT.match(port):
            raise ValueError(
                "Некорректный порт Extreme: {!r}".format(
                    port
                )
            )

        return {
            "prompt": EXTREME_PROMPT,
            "paging": "disable clipaging",
            "commands": (
                (
                    "show port {} information detail".format(
                        port
                    )
                ),
                "show ports {} info detail".format(port),
            ),
            "ssh": (
                "-o",
                "HostKeyAlgorithms=+ssh-rsa",
            ),
            "exit": "exit",
        }

    if vendor == "huawei":
        if not HUAWEI_PORT.match(port):
            raise ValueError(
                "Некорректный порт Huawei: {!r}".format(
                    port
                )
            )

        display_port = huawei_port_name(port)

        return {
            "prompt": HUAWEI_PROMPT,
            "paging": "screen-length 0 temporary",
            "commands": (
                "display interface " + display_port,
                (
                    "display current-configuration "
                    "interface " + display_port
                ),
            ),
            "ssh": (
                "-o",
                (
                    "KexAlgorithms="
                    "+diffie-hellman-group14-sha1"
                ),
                "-o",
                "HostKeyAlgorithms=+ssh-rsa",
                "-o",
                (
                    "PreferredAuthentications="
                    "password,keyboard-interactive"
                ),
                "-o",
                "PubkeyAuthentication=no",
            ),
            "exit": "quit",
        }

    raise ValueError(
        "Неподдерживаемый vendor: {!r}".format(
            vendor
        )
    )


def run_command(
    child,
    prompt,
    vendor,
    command,
    timeout,
):
    child.sendline(command)

    state = child.expect(
        [
            prompt,
            r"(?i)permission denied",
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=timeout,
    )

    if state != 0:
        output_tail = (child.before or "")[-2000:]
        raise RuntimeError(
            "Команда {!r} не вернула приглашение; "
            "состояние {}; вывод: {!r}".format(
                command,
                state,
                output_tail,
            )
        )

    lines = clean_lines(
        child.before,
        command,
    )

    diagnostic = "\n".join(lines)

    if CLI_ERROR_PATTERNS[vendor].search(
        diagnostic
    ):
        raise RuntimeError(
            "{} отклонил команду {!r}: {!r}".format(
                vendor,
                command,
                diagnostic[-1200:],
            )
        )

    return lines


def first_match(text, pattern, default="—"):
    match = re.search(
        pattern,
        text,
        re.IGNORECASE | re.MULTILINE,
    )

    if not match:
        return default

    return match.group(1).strip() or default


def integer_match(text, pattern):
    value = first_match(
        text,
        pattern,
        default="0",
    )

    try:
        return int(value)
    except ValueError:
        return 0


def parse_cisco(commands, port):
    interface_command = (
        "show interfaces {}".format(port)
    )
    switchport_command = (
        "show interfaces {} switchport".format(port)
    )

    interface_text = "\n".join(
        commands.get(interface_command) or []
    )
    switchport_text = "\n".join(
        commands.get(switchport_command) or []
    )

    first_line = (
        interface_text.splitlines()[0]
        if interface_text.splitlines()
        else ""
    )
    lowered_first = first_line.lower()

    if not first_line:
        admin_state = "unknown"
    elif "administratively down" in lowered_first:
        admin_state = "down"
    else:
        admin_state = "up"

    if re.search(
        r"\bis up,\s+line protocol is up\b",
        lowered_first,
    ):
        link_state = "up"
    elif " is down" in lowered_first:
        link_state = "down"
    else:
        link_state = "unknown"

    operational_mode = first_match(
        switchport_text,
        r"^\s*Operational Mode:\s*(.+)$",
    )
    administrative_mode = first_match(
        switchport_text,
        r"^\s*Administrative Mode:\s*(.+)$",
    )
    mode_text = (
        operational_mode
        + " "
        + administrative_mode
    ).lower()

    if "trunk" in mode_text:
        mode = "trunk"
    elif "access" in mode_text:
        mode = "access"
    else:
        mode = "unknown"

    access_vlan = first_match(
        switchport_text,
        r"^\s*Access Mode VLAN:\s*(.+)$",
    )
    native_vlan = first_match(
        switchport_text,
        (
            r"^\s*Trunking Native Mode "
            r"VLAN:\s*(.+)$"
        ),
    )

    return {
        "admin_state": admin_state,
        "link_state": link_state,
        "mode": mode,
        "description": first_match(
            interface_text,
            r"^\s*Description:\s*(.+)$",
        ),
        "vlan": (
            access_vlan
            if mode != "trunk"
            else native_vlan
        ),
        "speed": first_match(
            interface_text,
            (
                r"^\s*(?:Full|Half)-duplex,\s*"
                r"([^,\r\n]+)"
            ),
        ),
        "duplex": first_match(
            interface_text,
            r"^\s*((?:Full|Half))-duplex,",
        ),
        "input_errors": integer_match(
            interface_text,
            r"(\d+)\s+input errors",
        ),
        "output_errors": integer_match(
            interface_text,
            r"(\d+)\s+output errors",
        ),
    }


def parse_extreme(commands, port):
    information_command = (
        "show port {} information detail".format(
            port
        )
    )
    configuration_command = (
        "show ports {} info detail".format(port)
    )
    rxerrors_command = (
        "show ports {} rxerrors".format(port)
    )
    txerrors_command = (
        "show ports {} txerrors".format(port)
    )

    information_text = "\n".join(
        commands.get(information_command) or []
    )
    configuration_text = "\n".join(
        commands.get(configuration_command) or []
    )
    rxerrors_text = "\n".join(
        commands.get(rxerrors_command) or []
    )
    txerrors_text = "\n".join(
        commands.get(txerrors_command) or []
    )
    combined = (
        information_text
        + "\n"
        + configuration_text
    )

    port_state = first_match(
        combined,
        (
            r"^\s*(?:Admin state|Port State):"
            r"\s*(\S+)"
        ),
    )
    link_line = first_match(
        combined,
        r"^\s*Link State:\s*(.+)$",
    )
    link_value = (
        link_line.split(",", 1)[0]
        .strip()
        .lower()
    )

    admin_state = (
        "up"
        if port_state.lower() in {
            "enabled",
            "enable",
            "up",
        }
        else (
            "down"
            if port_state != "—"
            else "unknown"
        )
    )

    link_state = (
        "up"
        if link_value in {
            "ready",
            "active",
            "up",
        }
        else (
            "down"
            if link_value != "—"
            else "unknown"
        )
    )

    vlan_ids = []

    vlan_section = re.search(
        (
            r"(?ims)^\s*VLAN cfg:\s*(.*?)"
            r"^\s*STP cfg:"
        ),
        information_text,
    )

    if vlan_section:
        for value in re.findall(
            (
                r"(?:Internal|802\.1Q)\s+Tag"
                r"\s*=\s*(\d+)"
            ),
            vlan_section.group(1),
            re.IGNORECASE,
        ):
            if value not in vlan_ids:
                vlan_ids.append(value)

    mode = (
        "multi-vlan"
        if len(vlan_ids) > 1
        else (
            "single-vlan"
            if vlan_ids
            else "unknown"
        )
    )

    def port_error_total(text):
        numbers = []

        for line in text.splitlines():
            parts = line.split()

            if not parts:
                continue

            if (
                parts[0].rstrip(">").lower()
                != port.lower()
            ):
                continue

            numbers.extend(
                int(value)
                for value in parts[1:]
                if value.isdigit()
            )

        return sum(numbers)

    return {
        "admin_state": admin_state,
        "link_state": link_state,
        "mode": mode,
        "description": first_match(
            combined,
            r"^\s*Display String:\s*(.+)$",
        ),
        "vlan": (
            ", ".join(vlan_ids)
            if vlan_ids
            else "—"
        ),
        "speed": first_match(
            combined,
            (
                r"^\s*Link State:\s*[^,\r\n]+,"
                r"\s*([^,\r\n]+)"
            ),
        ),
        "duplex": first_match(
            combined,
            (
                r"^\s*Link State:\s*[^,\r\n]+,"
                r"\s*[^,\r\n]+,\s*([^,\r\n]+)"
            ),
        ),
        "input_errors": port_error_total(
            rxerrors_text
        ),
        "output_errors": port_error_total(
            txerrors_text
        ),
    }


def parse_huawei(commands, port):
    display_port = huawei_port_name(port)
    interface_command = (
        "display interface " + display_port
    )
    configuration_command = (
        "display current-configuration "
        "interface " + display_port
    )

    interface_text = "\n".join(
        commands.get(interface_command) or []
    )
    configuration_text = "\n".join(
        commands.get(configuration_command) or []
    )

    physical_state = first_match(
        interface_text,
        (
            r"^\s*\S+\s+current "
            r"state\s*:\s*(\S+)"
        ),
    )

    if physical_state.lower() == "up":
        link_state = "up"
    elif physical_state != "—":
        link_state = "down"
    else:
        link_state = "unknown"

    admin_state = (
        "down"
        if re.search(
            r"(?m)^\s*shutdown\s*$",
            configuration_text,
        )
        else "up"
    )

    link_type = first_match(
        configuration_text,
        r"^\s*port link-type\s+(\S+)",
    ).lower()

    access_vlan = first_match(
        configuration_text,
        r"^\s*port default vlan\s+(\d+)",
    )

    if link_type in {
        "access",
        "trunk",
        "hybrid",
    }:
        mode = link_type
    elif access_vlan != "—":
        mode = "access"
    else:
        mode = "unknown"

    trunk_vlan = first_match(
        configuration_text,
        (
            r"^\s*port trunk allow-pass "
            r"vlan\s+(.+)$"
        ),
    )
    hybrid_vlan = first_match(
        configuration_text,
        (
            r"^\s*port hybrid "
            r"(?:tagged|untagged) vlan\s+(.+)$"
        ),
    )

    if mode == "trunk":
        vlan = trunk_vlan
    elif mode == "hybrid":
        vlan = hybrid_vlan
    else:
        vlan = access_vlan

    return {
        "admin_state": admin_state,
        "link_state": link_state,
        "mode": mode,
        "description": first_match(
            interface_text,
            r"^\s*Description:\s*(.+)$",
        ),
        "vlan": vlan,
        "speed": first_match(
            interface_text,
            r"^\s*Speed\s*:\s*([^,\r\n]+)",
        ),
        "duplex": first_match(
            interface_text,
            r"^\s*Duplex\s*:\s*([^,\r\n]+)",
        ),
        "input_errors": integer_match(
            interface_text,
            r"Input:\s*\n(?:.*\n)*?\s*Total Error:\s*(\d+)",
        ),
        "output_errors": integer_match(
            interface_text,
            r"Output:\s*\n(?:.*\n)*?\s*Total Error:\s*(\d+)",
        ),
    }


def parse_diagnostics(vendor, commands, port):
    if vendor == "cisco":
        return parse_cisco(commands, port)

    if vendor == "extreme":
        return parse_extreme(commands, port)

    return parse_huawei(commands, port)


def apply_protection(
    diagnostics,
    explicit_protected,
    device_count,
):
    reasons = []
    mode = diagnostics.get(
        "mode",
        "unknown",
    )
    description = diagnostics.get(
        "description",
        "",
    )

    if explicit_protected:
        reasons.append(
            "порт явно указан в protected_ports"
        )

    if mode == "trunk":
        reasons.append(
            "режим порта: {}".format(mode)
        )

    if re.search(
        r"(?i)\b(?:uplink|trunk|магистрал)\b",
        str(description),
    ):
        reasons.append(
            "описание похоже на uplink/trunk"
        )

    if device_count >= 8:
        reasons.append(
            "на порту найдено устройств: {}".format(
                device_count
            )
        )

    diagnostics["device_count"] = device_count
    diagnostics["protected"] = bool(reasons)
    diagnostics["protection_reasons"] = reasons

    return diagnostics


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--vendor",
        required=True,
        choices=(
            "cisco",
            "extreme",
            "huawei",
        ),
    )
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--port", required=True)
    parser.add_argument(
        "--device-count",
        type=int,
        default=0,
    )
    parser.add_argument(
        "--protected",
        action="store_true",
    )
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    password = sys.stdin.readline().rstrip("\r\n")
    vendor = args.vendor.lower()
    profile = vendor_profile(
        vendor,
        args.port,
    )

    result = {
        "ok": False,
        "operation": "port_diagnostics",
        "status": "ERROR",
        "switch": args.name,
        "host": args.host,
        "user": args.user,
        "vendor": vendor,
        "port": args.port,
        "commands": {},
    }

    ssh_arguments = [
        "-tt",
        "-o",
        "ConnectTimeout=8",
    ]
    ssh_arguments.extend(
        profile["ssh"]
    )
    ssh_arguments.extend(
        [
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "{}@{}".format(
                args.user,
                args.host,
            ),
        ]
    )

    child = None

    try:
        ssh_binary = os.environ.get(
            "PORTSEC_SSH_BINARY",
            "/usr/bin/ssh",
        )

        child = portsec_profile_pin.spawn(pexpect, 
            ssh_binary,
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
                "SSH не запросил пароль; "
                "состояние {}".format(login_state)
            )

        child.sendline(password)

        authentication_state = child.expect(
            [
                profile["prompt"],
                r"(?i)permission denied",
                r"(?i)password:\s*",
                pexpect.EOF,
                pexpect.TIMEOUT,
            ],
            timeout=25,
        )

        if authentication_state != 0:
            raise RuntimeError(
                "После пароля не получено приглашение {}; "
                "состояние {}".format(
                    vendor,
                    authentication_state,
                )
            )

        paging = profile["paging"]
        result["commands"][paging] = run_command(
            child,
            profile["prompt"],
            vendor,
            paging,
            timeout=15,
        )

        for command in profile["commands"]:
            result["commands"][command] = run_command(
                child,
                profile["prompt"],
                vendor,
                command,
                timeout=45,
            )

        diagnostics = parse_diagnostics(
            vendor,
            result["commands"],
            args.port,
        )
        result["diagnostics"] = apply_protection(
            diagnostics,
            args.protected,
            max(0, args.device_count),
        )
        result["status"] = "DIAGNOSTICS_OK"
        result["ok"] = True

        child.sendline(profile["exit"])
        child.expect(
            [
                pexpect.EOF,
                pexpect.TIMEOUT,
            ],
            timeout=5,
        )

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
