#!/usr/bin/env python3

import portsec_profile_pin
import argparse
import json
import os
import re
import sys

import pexpect

from portsec_cli.huawei_ports import huawei_config_name, huawei_display_name

# ACTIONS-16: search SSH connect timeout = 4s


PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"(?:<[^>\r\n]+>|\[[^\]\r\n]+\])"
    r"[ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)

MAC_PATTERN = re.compile(
    r"^[0-9a-f]{4}(?:-[0-9a-f]{4}){2}$",
    re.IGNORECASE,
)

# ACTIONS-52: Huawei PORTSECSTATICFLP log fallback.
STATIC_FLAP_TIMESTAMP_PATTERN = re.compile(
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{4}\s+"
    r"\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2})?",
)
STATIC_FLAP_FIELDS_PATTERN = re.compile(
    r"PORTSECSTATICFLP.*?"
    r"MacAddr\s*=\s*(?P<mac>[0-9a-f]{4}(?:-[0-9a-f]{4}){2})"
    r"\s*,\s*VLAN\s*=\s*(?P<vlan>\d+)"
    r"\s*,\s*InterfaceName\s*=\s*"
    r"(?P<port>(?:Eth(?:ernet)?|GE|XGE|FE)\d+/\d+/\d+)",
    re.IGNORECASE | re.DOTALL,
)

CLI_ERROR_PATTERN = re.compile(
    r"(?i)(?:"
    r"error:|"
    r"unrecognized command|"
    r"wrong parameter|"
    r"incomplete command|"
    r"too many parameters"
    r")"
)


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


def mac_key(value):
    return re.sub(
        r"[^0-9a-f]",
        "",
        str(value).lower(),
    )


def normalize_fdb(lines):
    entries = []

    for line in lines:
        parts = str(line).split()

        if len(parts) < 4:
            continue

        if not MAC_PATTERN.match(parts[0]):
            continue

        mac = parts[0].lower()
        vlan = parts[1].split("/", 1)[0]
        port = parts[2]
        entry_type = parts[3].lower()

        if entry_type == "blackhole":
            normalized_type = "blackhole"
        elif entry_type == "dynamic":
            normalized_type = "dynamic"
        elif entry_type == "static":
            normalized_type = "static"
        else:
            normalized_type = entry_type

        entries.append(
            "{} {} {} {}".format(
                vlan,
                mac,
                normalized_type,
                port,
            )
        )

    return entries


def unique_lines(lines):
    unique = []
    seen = set()

    for line in lines:
        value = str(line)

        if value in seen:
            continue

        seen.add(value)
        unique.append(value)

    return unique


def format_mac(compact_mac):
    return "-".join(
        compact_mac[index:index + 4]
        for index in range(
            0,
            len(compact_mac),
            4,
        )
    )


def port_display_name(port):
    try:
        return huawei_display_name(port, allow_trunk=True)
    except ValueError:
        return ''


def parse_static_flap_records(lines, compact_mac):
    payload = "\n".join(str(line) for line in (lines or []))
    records = []
    by_key = {}
    timestamps = list(STATIC_FLAP_TIMESTAMP_PATTERN.finditer(payload))

    for index, timestamp_match in enumerate(timestamps):
        chunk_start = timestamp_match.start()
        chunk_end = (
            timestamps[index + 1].start()
            if index + 1 < len(timestamps)
            else len(payload)
        )
        chunk = payload[chunk_start:chunk_end]
        fields = STATIC_FLAP_FIELDS_PATTERN.search(chunk)

        if fields is None:
            continue

        event_mac = fields.group("mac").lower()
        event_key = mac_key(event_mac)

        if len(compact_mac) == 12:
            if event_key != compact_mac:
                continue
        elif compact_mac not in event_key:
            continue

        record_key = (
            event_key,
            str(fields.group("vlan")),
            str(fields.group("port")).lower(),
        )
        record = by_key.get(record_key)

        if record is None:
            record = {
                "mac": event_mac,
                "vlan": str(fields.group("vlan")),
                "port": str(fields.group("port")),
                "last_seen": str(timestamp_match.group(0)).strip(),
                "event_count": 0,
                "event_type": "PORTSECSTATICFLP",
            }
            by_key[record_key] = record
            records.append(record)

        record["event_count"] += 1

    return records


# ACTIONS-17: Huawei trunk role probe
def port_config_name(port):
    try:
        return huawei_config_name(port, allow_trunk=True)
    except ValueError:
        return ''


def classify_huawei_port_config(port, lines):
    value = str(port).strip()
    if re.match(r"^Eth-Trunk\d+$", value, re.IGNORECASE):
        return {"role": "transit", "reason": "Eth-Trunk"}

    payload = "\n".join(str(line) for line in (lines or [])).lower()
    if re.search(r"(?:^|\s)port\s+link-type\s+trunk(?:\s|$)", payload):
        return {"role": "transit", "reason": "port link-type trunk"}
    if re.search(r"(?:^|\s)port\s+link-type\s+access(?:\s|$)", payload):
        return {"role": "edge", "reason": "port link-type access"}
    return {}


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

    if CLI_ERROR_PATTERN.search(diagnostic):
        raise RuntimeError(
            "Huawei VRP отклонил команду {!r}: {!r}".format(
                command,
                diagnostic[-1200:],
            )
        )

    return lines


def save_result(path, data):
    if str(path) == "-":
        json.dump(
            data,
            sys.stdout,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        sys.stdout.write("\n")
        sys.stdout.flush()
        return

    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--mac", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    password = sys.stdin.readline().rstrip("\r\n")
    compact_mac = mac_key(args.mac)

    result = {
        "ok": False,
        "status": "ERROR",
        "switch": args.name,
        "host": args.host,
        "user": args.user,
        "vendor": "huawei",
        "requested_mac": args.mac,
        "commands": {},
    }

    if len(compact_mac) not in (4, 12):
        result["error"] = (
            "MAC должен содержать 4 или 12 "
            "шестнадцатеричных символов"
        )
        save_result(args.output, result)
        return 2

    if len(compact_mac) == 12:
        search_command = (
            "display mac-address "
            + format_mac(compact_mac)
        )
    else:
        search_command = (
            "display mac-address | include "
            + compact_mac
        )

    ssh_arguments = [
        "-tt",
        "-o",
        "ConnectTimeout=4",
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
            output_tail = (child.before or "")[-1200:]
            raise RuntimeError(
                "SSH не запросил пароль Huawei; "
                "состояние {}; вывод: {!r}".format(
                    login_state,
                    output_tail,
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
            output_tail = (child.before or "")[-1200:]
            raise RuntimeError(
                "После пароля не получено приглашение "
                "Huawei VRP; состояние {}; вывод: {!r}".format(
                    authentication_state,
                    output_tail,
                )
            )

        paging_command = "screen-length 0 temporary"
        result["current_command"] = paging_command
        result["commands"][paging_command] = run_command(
            child,
            paging_command,
            timeout=15,
        )

        result["current_command"] = search_command
        result["commands"][search_command] = run_command(
            child,
            search_command,
            timeout=45,
        )

        search_entries = normalize_fdb(
            result["commands"][search_command]
        )

        if len(compact_mac) == 12:
            mac_entries = [
                line
                for line in search_entries
                if mac_key(line.split()[1]) == compact_mac
            ]
        else:
            mac_entries = [
                line
                for line in search_entries
                if compact_mac in mac_key(line.split()[1])
            ]

        mac_entries = unique_lines(mac_entries)

        # ACTIONS-47: Huawei sticky/security fallback search.
        # A stale SecureSticky/Security entry may remain after the ordinary
        # MAC table stops returning the endpoint. In that state the port is
        # still unknown, so the existing per-port probes cannot start.
        # Only when the normal lookup is empty, query the global secure MAC
        # tables, recover the physical port, and then continue through the
        # existing per-port verification and role-classification path.
        sticky_fallback_used = False
        sticky_fallback_errors = []

        if not mac_entries:
            sticky_fallback_used = True
            fallback_commands = (
                "display mac-address sticky",
                "display mac-address security",
            )

            for fallback_command in fallback_commands:
                try:
                    result["current_command"] = fallback_command
                    fallback_lines = run_command(
                        child,
                        fallback_command,
                        timeout=60,
                    )
                    result["commands"][fallback_command] = fallback_lines
                    fallback_entries = normalize_fdb(fallback_lines)

                    if len(compact_mac) == 12:
                        fallback_matches = [
                            line
                            for line in fallback_entries
                            if mac_key(line.split()[1]) == compact_mac
                        ]
                    else:
                        fallback_matches = [
                            line
                            for line in fallback_entries
                            if compact_mac in mac_key(line.split()[1])
                        ]

                    mac_entries.extend(fallback_matches)

                except Exception as error:
                    # VRP releases differ in supported display variants.
                    # A rejected optional fallback must not turn an ordinary
                    # read-only search into a device polling failure.
                    sticky_fallback_errors.append(
                        "{}: {}".format(
                            fallback_command,
                            error,
                        )
                    )

            mac_entries = unique_lines(mac_entries)

        result["sticky_fallback_used"] = sticky_fallback_used
        result["sticky_fallback_errors"] = sticky_fallback_errors

        # ACTIONS-52: always collect Huawei static-MAC flapping events for
        # the requested MAC suffix. This read-only source is independent of
        # whether the live MAC/sticky tables already returned a match.
        static_flap_records = []
        static_flap_log_error = ""
        log_suffix = compact_mac[-4:]
        log_errors = []
        seen_flap = set()
        for base_cmd in ("display logbuffer | include ", "display trapbuffer | include "):
            log_command = base_cmd + log_suffix
            try:
                result["current_command"] = log_command
                log_lines = run_command(child, log_command, timeout=60)
                result["commands"][log_command] = log_lines
                for rec in parse_static_flap_records(log_lines, compact_mac):
                    key = (rec.get("mac"), rec.get("port"), rec.get("vlan"))
                    if key not in seen_flap:
                        seen_flap.add(key)
                        static_flap_records.append(rec)
            except Exception as error:
                log_errors.append("{}: {}".format(log_command, error))
        static_flap_log_error = "; ".join(log_errors)

        result["static_flap_records"] = static_flap_records
        result["static_flap_log_error"] = static_flap_log_error

        ports = []

        for line in mac_entries:
            port = line.split()[-1]
            display_name = port_display_name(port)

            if (
                display_name
                and display_name not in ports
            ):
                ports.append(display_name)

        port_entries = []

        port_command_templates = (
            "display mac-address dynamic {}",
            "display mac-address sticky {}",
            "display mac-address security {}",
        )

        for display_name in ports:
            for command_template in port_command_templates:
                port_command = command_template.format(
                    display_name
                )
                result["current_command"] = port_command
                result["commands"][port_command] = run_command(
                    child,
                    port_command,
                    timeout=60,
                )
                port_entries.extend(
                    normalize_fdb(
                        result["commands"][port_command]
                    )
                )

        port_roles = {}
        role_probe_errors = []
        role_ports = []
        for line in mac_entries:
            parts = str(line).split()
            if len(parts) < 4:
                continue
            short_port = parts[-1]
            if short_port not in role_ports:
                role_ports.append(short_port)

        for short_port in role_ports:
            config_name = port_config_name(short_port)
            if not config_name:
                continue
            role_command = (
                "display current-configuration interface " + config_name
            )
            try:
                role_lines = run_command(child, role_command, timeout=25)
                result["commands"][role_command] = role_lines
                role = classify_huawei_port_config(short_port, role_lines)
                if role:
                    port_roles[str(short_port).strip().lower()] = role
            except Exception as error:
                # Search must not fail because an older VRP image lacks this
                # optional read-only probe.
                role_probe_errors.append(
                    "{}: {}".format(role_command, error)
                )

        all_entries = unique_lines(
            port_entries + mac_entries
        )
        blackhole_entries = [
            line
            for line in mac_entries
            if line.split()[2] == "blackhole"
        ]

        result["mac_entries"] = mac_entries
        result["all_mac_entries"] = all_entries
        result["arp_entries"] = []
        result["blackhole_entries"] = (
            blackhole_entries
        )
        result["all_blackhole_entries"] = []
        result["is_blackholed"] = bool(
            blackhole_entries
        )
        result["port_roles"] = port_roles
        result["port_role_probe_errors"] = role_probe_errors

        if result["is_blackholed"]:
            result["status"] = "BLACKHOLE"
        elif mac_entries:
            result["status"] = "FOUND"
        else:
            result["status"] = "NOT_FOUND"

        result["ok"] = True
        result.pop("current_command", None)

        child.sendline("quit")
        child.expect(
            [pexpect.EOF, pexpect.TIMEOUT],
            timeout=5,
        )

    except KeyboardInterrupt:
        result["error"] = "Тест прерван пользователем"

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
