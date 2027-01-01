#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import portsec_profile_pin
import argparse
import json
import os
import re
import sys

import pexpect

PROMPT = r"(?m)^[^\r\n]+[>#]\s*$"
MAC_TABLE_PATTERN = re.compile(
    r"^\s*(\S+)\s+([0-9a-f]{4}(?:\.[0-9a-f]{4}){2})\s+"
    r"(\S+)\s+(\S+)\s*$",
    re.IGNORECASE,
)
PORTSEC_PATTERN = re.compile(
    r"^\s*(\d+)\s+([0-9a-f]{4}(?:\.[0-9a-f]{4}){2})\s+"
    r"(\S+)\s+(\S+)(?:\s+.*)?$",
    re.IGNORECASE,
)
PHYSICAL_PORT_PATTERN = re.compile(
    r"^(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|"
    r"Eth|Ethernet|Po|Port-channel)\d+(?:/\d+){0,2}$",
    re.IGNORECASE,
)
CLI_ERROR_PATTERN = re.compile(
    r"(?i)(?:%\s*(?:invalid|incomplete|ambiguous)|invalid input|unknown command)"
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
def mac_key(value):
    return re.sub(r"[^0-9a-f]", "", str(value).lower())


def format_mac(compact):
    return "{}.{}.{}".format(compact[0:4], compact[4:8], compact[8:12])


def normalize_port(value):
    text = str(value).strip()
    replacements = (
        (r"^FastEthernet", "Fa"),
        (r"^GigabitEthernet", "Gi"),
        (r"^TenGigabitEthernet", "Te"),
        (r"^Port-channel", "Po"),
        (r"^Ethernet", "Eth"),
    )
    for pattern, replacement in replacements:
        text = re.sub(pattern, replacement, text, flags=re.IGNORECASE)
    return text


def normalize_mac_table(lines):
    entries = []
    blackholes = []

    for line in lines:
        match = MAC_TABLE_PATTERN.match(str(line))
        if not match:
            continue

        vlan, mac, entry_type, port = match.groups()
        compact = mac_key(mac)
        if len(compact) != 12:
            continue

        normalized_mac = format_mac(compact)

        if port.lower() == "drop":
            blackholes.append(
                "{} {} blackhole Drop".format(vlan, normalized_mac)
            )
            continue

        if not PHYSICAL_PORT_PATTERN.fullmatch(port):
            continue

        entries.append(
            "{} {} {} {}".format(
                vlan,
                normalized_mac,
                str(entry_type).lower(),
                normalize_port(port),
            )
        )

    return entries, blackholes


def normalize_port_security(lines):
    entries = []

    for line in lines:
        match = PORTSEC_PATTERN.match(str(line))
        if not match:
            continue

        vlan, mac, secure_type, port = match.groups()
        compact = mac_key(mac)
        if len(compact) != 12:
            continue

        type_key = str(secure_type).strip().lower()
        type_map = {
            "securesticky": "sticky",
            "secureconfigured": "secure-configured",
            "securedynamic": "secure-dynamic",
        }
        entry_type = type_map.get(type_key, type_key)

        if not PHYSICAL_PORT_PATTERN.fullmatch(port):
            continue

        entries.append(
            "{} {} {} {}".format(
                vlan,
                format_mac(compact),
                entry_type,
                normalize_port(port),
            )
        )

    return entries



# ACTIONS-50: Cisco violation log fallback is historical evidence only.
# Never transform a violation into an active MAC/Port Security entry.
VIOLATION_MAC_PORT = re.compile(
    r"(?i)\bMAC\s+(?:address\s+)?"
    r"([0-9a-f]{4}(?:[.:-]?[0-9a-f]{4}){2}|"
    r"[0-9a-f]{2}(?::[0-9a-f]{2}){5})"
    r"\s+on\s+port\s+"
    r"((?:FastEthernet|GigabitEthernet|TenGigabitEthernet|"
    r"Ethernet|Port-channel|Fa|Gi|Te|Eth|Po)\d+(?:/\d+){0,2})\b",
    re.IGNORECASE,
)


def parse_violation_log(lines, compact_mac):
    """Group matching PSECURE_VIOLATION events by (full MAC, physical port).

    IOS may wrap a syslog event onto the next terminal line. A matching
    MAC alone is NOT evidence of an active secure address or port VLAN.
    """
    grouped = {}
    lines = [str(line) for line in (lines or [])]
    for index, line in enumerate(lines):
        if not re.search(r"%PORT_SECURITY-\d+-PSECURE_VIOLATION:", line, re.I):
            continue
        # Do not accidentally merge two separate syslog events.
        fragment = [line]
        for follow in lines[index + 1:index + 3]:
            if re.search(r"%[A-Z_]+-\d+-[A-Z_]+:", follow, re.I):
                break
            fragment.append(follow)
        match = VIOLATION_MAC_PORT.search(" ".join(fragment))
        if not match:
            continue
        full_mac = mac_key(match.group(1))
        if len(full_mac) != 12 or compact_mac not in full_mac:
            continue
        port = normalize_port(match.group(2))
        if not PHYSICAL_PORT_PATTERN.fullmatch(port):
            continue
        identity = (full_mac, port.lower())
        timestamp = re.split(
            r"%PORT_SECURITY-\d+-PSECURE_VIOLATION:",
            line, maxsplit=1, flags=re.I,
        )[0].strip() or "время не указано"
        if identity not in grouped:
            grouped[identity] = {
                "mac": format_mac(full_mac),
                "port": port,
                "last_seen": timestamp[:100],
                "event_count": 0,
                "source": "show logging",
                "historical": True,
            }
        grouped[identity]["event_count"] += 1
        grouped[identity]["last_seen"] = timestamp[:100]
    return list(grouped.values())

def unique_lines(lines):
    values = []
    seen = set()
    for line in lines:
        value = str(line)
        if value in seen:
            continue
        seen.add(value)
        values.append(value)
    return values


def matching_ports_for_request(mac_entries, secure_entries, compact_mac):
    ports = []

    for line in list(secure_entries) + list(mac_entries):
        parts = str(line).split()
        if len(parts) != 4:
            continue
        if compact_mac not in mac_key(parts[1]):
            continue
        port = normalize_port(parts[3])
        if port not in ports:
            ports.append(port)

    return ports


def prefer_secure_entries(mac_entries, secure_entries):
    secure_keys = set()
    values = []
    seen = set()

    for line in secure_entries:
        parts = line.split()
        if len(parts) != 4:
            continue
        identity = (
            mac_key(parts[1]),
            str(parts[0]),
            normalize_port(parts[3]).lower(),
        )
        secure_keys.add(identity)
        if line not in seen:
            seen.add(line)
            values.append(line)

    for line in mac_entries:
        parts = line.split()
        if len(parts) != 4:
            continue
        identity = (
            mac_key(parts[1]),
            str(parts[0]),
            normalize_port(parts[3]).lower(),
        )
        if identity in secure_keys or line in seen:
            continue
        seen.add(line)
        values.append(line)

    return values


def requested(line, compact_mac):
    parts = str(line).split()
    return len(parts) == 4 and compact_mac in mac_key(parts[1])


def command_has_error(lines):
    return bool(CLI_ERROR_PATTERN.search("\n".join(str(x) for x in lines)))


# ACTIONS-17: Cisco switchport role probe
def classify_cisco_switchport(port, lines):
    normalized = normalize_port(port)
    if normalized.lower().startswith("po"):
        return {"role": "transit", "reason": "Port-channel"}

    payload = "\n".join(str(line) for line in (lines or [])).lower()
    if re.search(r"(?:administrative|operational) mode:\s*trunk", payload):
        return {"role": "transit", "reason": "switchport trunk"}
    if re.search(r"(?:administrative|operational) mode:\s*(?:static )?access", payload):
        return {"role": "edge", "reason": "switchport access"}
    return {}


def run_command(child, command, timeout=30):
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
        tail = (child.before or "")[-1600:]
        raise RuntimeError(
            "Команда {!r} не вернула приглашение; состояние {}; вывод: {!r}".format(
                command, state, tail
            )
        )
    return clean_lines(child.before, command)


def run_with_fallback(child, result, primary, fallback, timeout=30):
    lines = run_command(child, primary, timeout=timeout)
    result["commands"][primary] = lines
    if command_has_error(lines) and fallback:
        lines = run_command(child, fallback, timeout=timeout)
        result["commands"][fallback] = lines
    return lines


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

    if len(compact_mac) not in (4, 12):
        raise ValueError(
            "MAC должен содержать 4 или 12 шестнадцатеричных символов"
        )
    if not password:
        raise ValueError("Пароль не передан в stdin.")

    suffix = compact_mac[-4:]
    result = {
        "ok": False,
        "status": "ERROR",
        "switch": args.name,
        "host": args.host,
        "user": args.user,
        "vendor": "cisco",
        "requested_mac": args.mac,
        "mac_suffix": suffix,
        "commands": {},
        "search_profile": "actions-50-cisco-violation-log",
        "violation_records": [],
    }

    connect_timeout = os.environ.get("PORTSEC_SSH_CONNECT_TIMEOUT", "4")
    try:
        connect_timeout = max(2, min(int(connect_timeout), 15))
    except (TypeError, ValueError):
        connect_timeout = 4

    ssh_arguments = [
        "-tt",
        "-o", "ConnectTimeout={}".format(connect_timeout),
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

    child = None

    try:
        ssh_binary = os.environ.get("PORTSEC_SSH_BINARY", "/usr/bin/ssh")
        child = portsec_profile_pin.spawn(pexpect, 
            ssh_binary,
            ssh_arguments,
            encoding="utf-8",
            codec_errors="replace",
            timeout=45,
        )
        child.delaybeforesend = 0.02

        login_state = child.expect(
            [
                r"(?i)password:\s*",
                r"(?i)permission denied",
                pexpect.EOF,
                pexpect.TIMEOUT,
            ],
            timeout=max(8, connect_timeout + 4),
        )
        if login_state != 0:
            tail = (child.before or "")[-1200:]
            raise RuntimeError(
                "SSH не запросил пароль или отказал до аутентификации; "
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
            timeout=20,
        )
        if authentication_state != 0:
            tail = (child.before or "")[-1200:]
            raise RuntimeError(
                "После пароля не получено приглашение Cisco; "
                "состояние {}; вывод: {!r}".format(authentication_state, tail)
            )

        paging = "terminal length 0"
        result["commands"][paging] = run_command(child, paging, timeout=10)

        # ACTIONS-49: resilient Cisco MAC suffix lookup.
        # Older IOS releases may apply case-sensitive CLI filtering to
        # `| include`, while MAC addresses can be rendered in upper case.
        # For a 4-hex suffix we therefore try lower/upper filtered variants,
        # then parse the complete port-security table in Python.  Only if the
        # port is still unknown do we read the complete MAC table.
        cisco_search_fallbacks = []

        if len(compact_mac) == 12:
            formatted = format_mac(compact_mac)
            needle = formatted

            mac_primary = "show mac address-table address {}".format(formatted)
            mac_lines = run_command(child, mac_primary, timeout=20)
            result["commands"][mac_primary] = mac_lines

            if command_has_error(mac_lines):
                mac_legacy = "show mac-address-table address {}".format(formatted)
                cisco_search_fallbacks.append(mac_legacy)
                mac_lines = run_command(child, mac_legacy, timeout=20)
                result["commands"][mac_legacy] = mac_lines

            if command_has_error(mac_lines):
                mac_filtered = "show mac address-table | include {}".format(formatted)
                cisco_search_fallbacks.append(mac_filtered)
                mac_lines = run_command(child, mac_filtered, timeout=20)
                result["commands"][mac_filtered] = mac_lines

            mac_entries, blackholes_from_search = normalize_mac_table(mac_lines)
        else:
            needle = suffix
            mac_entries = []
            blackholes_from_search = []

            mac_filters = [suffix]
            if suffix.upper() != suffix:
                mac_filters.append(suffix.upper())

            modern_mac_filter_supported = True
            for mac_filter in mac_filters:
                mac_command = "show mac address-table | include {}".format(mac_filter)
                if mac_command != "show mac address-table | include {}".format(suffix):
                    cisco_search_fallbacks.append(mac_command)
                mac_lines = run_command(child, mac_command, timeout=20)
                result["commands"][mac_command] = mac_lines
                if command_has_error(mac_lines):
                    modern_mac_filter_supported = False
                    break
                parsed, parsed_blackholes = normalize_mac_table(mac_lines)
                mac_entries.extend(parsed)
                blackholes_from_search.extend(parsed_blackholes)
                if any(requested(line, compact_mac) for line in parsed):
                    break

            if not modern_mac_filter_supported:
                for mac_filter in mac_filters:
                    legacy_mac_command = "show mac-address-table | include {}".format(mac_filter)
                    cisco_search_fallbacks.append(legacy_mac_command)
                    legacy_mac_lines = run_command(child, legacy_mac_command, timeout=20)
                    result["commands"][legacy_mac_command] = legacy_mac_lines
                    if command_has_error(legacy_mac_lines):
                        break
                    parsed, parsed_blackholes = normalize_mac_table(legacy_mac_lines)
                    mac_entries.extend(parsed)
                    blackholes_from_search.extend(parsed_blackholes)
                    if any(requested(line, compact_mac) for line in parsed):
                        break

            mac_entries = unique_lines(mac_entries)
            blackholes_from_search = unique_lines(blackholes_from_search)

        secure_entries = []
        secure_filters = [needle]
        if len(compact_mac) == 4 and needle.upper() != needle:
            secure_filters.append(needle.upper())

        secure_filter_supported = True
        for secure_filter in secure_filters:
            secure_command = "show port-security address | include {}".format(secure_filter)
            if secure_command != "show port-security address | include {}".format(needle):
                cisco_search_fallbacks.append(secure_command)
            secure_lines = run_command(child, secure_command, timeout=20)
            result["commands"][secure_command] = secure_lines
            if command_has_error(secure_lines):
                secure_filter_supported = False
                break
            secure_entries.extend(normalize_port_security(secure_lines))
            if any(requested(line, compact_mac) for line in secure_entries):
                break

        # Important ACTIONS-49 fallback: an empty filtered response is not
        # treated as proof that the MAC is absent.  Parse the full secure table
        # locally so suffix matching is case-insensitive and IOS-format agnostic.
        if not any(requested(line, compact_mac) for line in secure_entries):
            secure_full = "show port-security address"
            cisco_search_fallbacks.append(secure_full)
            secure_full_lines = run_command(child, secure_full, timeout=35)
            result["commands"][secure_full] = secure_full_lines
            if not command_has_error(secure_full_lines):
                secure_entries.extend(normalize_port_security(secure_full_lines))

        secure_entries = unique_lines(secure_entries)

        matching_ports = matching_ports_for_request(
            mac_entries,
            secure_entries,
            compact_mac,
        )

        # Last read-only fallback for suffix search: if secure/sticky data still
        # did not reveal a port, parse the complete MAC table locally.  This is
        # deliberately last because large Catalyst tables are slower to return.
        if len(compact_mac) == 4 and not matching_ports:
            full_mac_command = "show mac address-table"
            cisco_search_fallbacks.append(full_mac_command)
            full_mac_lines = run_command(child, full_mac_command, timeout=45)
            result["commands"][full_mac_command] = full_mac_lines

            if command_has_error(full_mac_lines):
                full_mac_command = "show mac-address-table"
                cisco_search_fallbacks.append(full_mac_command)
                full_mac_lines = run_command(child, full_mac_command, timeout=45)
                result["commands"][full_mac_command] = full_mac_lines

            if not command_has_error(full_mac_lines):
                parsed, parsed_blackholes = normalize_mac_table(full_mac_lines)
                mac_entries.extend(parsed)
                blackholes_from_search.extend(parsed_blackholes)
                mac_entries = unique_lines(mac_entries)
                blackholes_from_search = unique_lines(blackholes_from_search)
                matching_ports = matching_ports_for_request(
                    mac_entries,
                    secure_entries,
                    compact_mac,
                )

        result["cisco_search_fallbacks"] = unique_lines(cisco_search_fallbacks)

        # A Cisco Drop entry has no physical port. Search it only when the
        # ordinary/secure tables did not already locate a physical candidate.
        drop_blackholes = []
        if not matching_ports and not blackholes_from_search:
            drop_command = "show mac address-table static | include {}".format(needle)
            drop_lines = run_command(child, drop_command, timeout=20)
            result["commands"][drop_command] = drop_lines
            _drop_entries, drop_blackholes = normalize_mac_table(drop_lines)

        port_mac_entries = []
        port_roles = {}
        port_role_probe_errors = []
        for port in matching_ports:
            port_command = "show mac address-table interface {}".format(port)
            port_lines = run_command(child, port_command, timeout=30)
            result["commands"][port_command] = port_lines

            if command_has_error(port_lines):
                # ACTIONS-48: try the older exact interface syntax before
                # downloading the complete MAC table.
                legacy_port_command = "show mac-address-table interface {}".format(port)
                legacy_port_lines = run_command(
                    child,
                    legacy_port_command,
                    timeout=30,
                )
                result["commands"][legacy_port_command] = legacy_port_lines

                if command_has_error(legacy_port_lines):
                    fallback = "show mac address-table"
                    fallback_lines = run_command(child, fallback, timeout=45)
                    result["commands"][fallback] = fallback_lines
                    parsed, fallback_blackholes = normalize_mac_table(fallback_lines)
                    blackholes_from_search.extend(fallback_blackholes)
                    port_mac_entries.extend(
                        line
                        for line in parsed
                        if line.split()[-1].lower() == port.lower()
                    )
                else:
                    parsed, port_blackholes = normalize_mac_table(legacy_port_lines)
                    blackholes_from_search.extend(port_blackholes)
                    port_mac_entries.extend(parsed)
            else:
                parsed, port_blackholes = normalize_mac_table(port_lines)
                blackholes_from_search.extend(port_blackholes)
                port_mac_entries.extend(parsed)

            secure_command = "show port-security interface {} address".format(port)
            port_secure_lines = run_command(child, secure_command, timeout=30)
            result["commands"][secure_command] = port_secure_lines
            if not command_has_error(port_secure_lines):
                secure_entries.extend(normalize_port_security(port_secure_lines))

            aggregate_role = classify_cisco_switchport(port, [])
            if aggregate_role:
                port_roles[normalize_port(port).lower()] = aggregate_role
            else:
                role_command = "show interfaces {} switchport".format(port)
                try:
                    role_lines = run_command(child, role_command, timeout=20)
                    result["commands"][role_command] = role_lines
                    if not command_has_error(role_lines):
                        role = classify_cisco_switchport(port, role_lines)
                        if role:
                            port_roles[normalize_port(port).lower()] = role
                except Exception as error:
                    port_role_probe_errors.append(
                        "{}: {}".format(role_command, error)
                    )

        arp_lines = []
        if matching_ports:
            # ACTIONS-48: ARP is only UI enrichment (IP next to a MAC).
            # Filter by the requested MAC first instead of reading the whole
            # ARP table on every successful search.
            arp_command = "show ip arp | include {}".format(needle)
            arp_lines = run_command(child, arp_command, timeout=20)
            result["commands"][arp_command] = arp_lines

            if command_has_error(arp_lines):
                arp_fallback = "show ip arp"
                arp_lines = run_command(child, arp_fallback, timeout=35)
                result["commands"][arp_fallback] = arp_lines

        all_entries = prefer_secure_entries(
            unique_lines(port_mac_entries + mac_entries),
            unique_lines(secure_entries),
        )
        all_blackholes = unique_lines(blackholes_from_search + drop_blackholes)

        result["mac_entries"] = [
            line for line in all_entries if requested(line, compact_mac)
        ]
        result["all_mac_entries"] = all_entries
        result["arp_entries"] = arp_lines
        result["blackhole_entries"] = [
            line for line in all_blackholes if requested(line, compact_mac)
        ]
        result["all_blackhole_entries"] = all_blackholes
        result["is_blackholed"] = bool(result["blackhole_entries"])
        result["port_roles"] = port_roles
        result["port_role_probe_errors"] = port_role_probe_errors

        # ACTIONS-50: only when the current MAC/secure and blackhole lookups
        # did not find the requested MAC. Read-only, best-effort, no port probes
        # or state-changing commands based on historical syslog evidence.
        if not result["mac_entries"] and not result["blackhole_entries"]:
            violation_filters = [suffix]
            if suffix.upper() != suffix:
                violation_filters.append(suffix.upper())
            for log_filter in violation_filters:
                log_command = "show logging | include {}".format(log_filter)
                try:
                    log_lines = run_command(child, log_command, timeout=20)
                    result["commands"][log_command] = log_lines
                    if command_has_error(log_lines):
                        result["violation_lookup_error"] = (
                            "Коммутатор не поддерживает фильтрацию журнала."
                        )
                        break
                    parsed = parse_violation_log(log_lines, compact_mac)
                    if parsed:
                        result["violation_records"] = parsed
                        break
                except Exception as log_error:
                    result["violation_lookup_error"] = (
                        "Не удалось прочитать журнал: {}".format(
                            type(log_error).__name__
                        )
                    )
                    # The core search still succeeds; log fallback is optional.
                    break

        if result["is_blackholed"]:
            result["status"] = "BLACKHOLE"
        elif result["mac_entries"]:
            result["status"] = "FOUND"
        elif result["violation_records"]:
            result["status"] = "LOG_ONLY"
        else:
            result["status"] = "NOT_FOUND"

        result["ok"] = True

        child.sendline("exit")
        child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=1)

    except Exception as error:
        result["error"] = "{}: {}".format(type(error).__name__, error)

    finally:
        if child is not None and child.isalive():
            child.close(force=True)
        save_result(args.output, result)

    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
