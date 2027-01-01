#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import ipaddress
import json
import os
import re
import sys
import time

import pexpect

PROMPT = r"(?m)^(?:\r+)?[ \t]*(?:\x1b\[[0-9;?]*[ -/]*[@-~])*[A-Za-z0-9][A-Za-z0-9_.:/()@-]{0,126}[>#][ \t]*\r?$"
MAC_TOKEN = re.compile(
    r"(?i)(?<![0-9a-f])(?:[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}|"
    r"[0-9a-f]{4}(?:-[0-9a-f]{4}){2}|"
    r"[0-9a-f]{2}(?::[0-9a-f]{2}){5})(?![0-9a-f])"
)
IPV4_TOKEN = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
CLI_ERROR_PATTERN = re.compile(
    r"(?i)(?:%\s*(?:invalid|incomplete|ambiguous)|invalid command|"
    r"invalid input|unknown command|ambiguous command|incomplete command)"
)
SSH_FATAL_PATTERN = re.compile(
    r"(?i)(?:no matching host key type found|no matching key exchange method found|"
    r"no matching cipher found|connection refused|connection timed out|"
    r"no route to host|could not resolve hostname|connection reset|connection closed)"
)


def mac_key(value):
    return re.sub(r"[^0-9a-f]", "", str(value).lower())


def format_mac(compact):
    return "{}.{}.{}".format(compact[0:4], compact[4:8], compact[8:12])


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


def command_has_error(lines):
    return bool(CLI_ERROR_PATTERN.search("\n".join(str(x) for x in lines)))


def wait_for_nxos_prompt(child, timeout=20, wake_once=True):
    """Wait for an NX-OS prompt after authentication.

    Older Nexus releases can accept the password and emit only CR/LF until
    the client sends one additional Enter.  The observed NX7 also places an
    extra carriage-return before its hostname prompt ("\rDM-NX7-MAIN#"),
    so PROMPT deliberately accepts that legacy framing.
    """
    deadline = time.monotonic() + timeout
    wake_sent = False
    transcript = []
    patterns = [
        PROMPT,
        r"(?i)permission denied",
        r"(?i)password:\s*",
        SSH_FATAL_PATTERN,
        pexpect.EOF,
        pexpect.TIMEOUT,
    ]

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            tail = "".join(transcript)[-1800:]
            raise RuntimeError(
                "После пароля не получено приглашение NX-OS; вывод: {!r}".format(tail)
            )

        state = child.expect(patterns, timeout=min(4, max(1, remaining)))
        before = child.before or ""
        transcript.append(before)

        if state == 0:
            return "".join(transcript)
        if state in (1, 2):
            tail = "".join(transcript)[-1400:]
            raise RuntimeError(
                "NX-OS отклонил пароль или повторно запросил пароль; вывод: {!r}".format(tail)
            )
        if state == 3:
            tail = "".join(transcript)[-1400:]
            raise RuntimeError("SSH ошибка до приглашения NX-OS: {!r}".format(tail))
        if state == 4:
            tail = "".join(transcript)[-1400:]
            raise RuntimeError(
                "SSH завершился до появления приглашения NX-OS; вывод: {!r}".format(tail)
            )

        # TIMEOUT.  On the first quiet interval send exactly one Enter,
        # matching the successful manual login procedure on the NX7.
        if wake_once and not wake_sent:
            child.sendline("")
            wake_sent = True


def build_ssh_arguments(user, host, connect_timeout):
    # Keep the legacy exception scoped to this NX-OS subprocess only.
    # The live NX7 was verified to need ssh-rsa host keys, while its KEX and
    # ciphers work with the system defaults, so do not enable extra legacy
    # algorithms globally or unnecessarily.
    return [
        "-tt",
        "-o", "ConnectTimeout={}".format(connect_timeout),
        "-o", "HostKeyAlgorithms=+ssh-rsa",
        "-o", "PreferredAuthentications=password,keyboard-interactive",
        "-o", "PubkeyAuthentication=no",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "{}@{}".format(user, host),
    ]


def run_command(child, command, timeout=30):
    child.sendline(command)
    state = child.expect(
        [PROMPT, r"(?i)permission denied", pexpect.EOF, pexpect.TIMEOUT],
        timeout=timeout,
    )
    if state != 0:
        tail = (child.before or "")[-1800:]
        raise RuntimeError(
            "Команда {!r} не вернула приглашение NX-OS; состояние {}; вывод: {!r}".format(
                command, state, tail
            )
        )
    return clean_lines(child.before, command)


def valid_ipv4(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


def parse_arp_lines(lines, requested):
    matches = []
    seen = set()
    for line in lines:
        mac_match = MAC_TOKEN.search(str(line))
        if not mac_match:
            continue
        compact = mac_key(mac_match.group(0))
        if len(compact) != 12 or requested not in compact:
            continue
        ip_match = IPV4_TOKEN.search(str(line))
        if not ip_match:
            continue
        ip_value = valid_ipv4(ip_match.group(0))
        if not ip_value:
            continue
        tokens = str(line).split()
        interface = "—"
        mac_index = None
        for index, token in enumerate(tokens):
            if mac_key(token) == compact:
                mac_index = index
                break
        if mac_index is not None and mac_index + 1 < len(tokens):
            interface = tokens[mac_index + 1]
        vlan = "—"
        vlan_match = re.match(r"(?i)^vlan(\d+)$", interface)
        if vlan_match:
            vlan = vlan_match.group(1)
        identity = (ip_value, compact, interface)
        if identity in seen:
            continue
        seen.add(identity)
        matches.append(
            {
                "ip": ip_value,
                "mac": format_mac(compact),
                "interface": interface,
                "vlan": vlan,
            }
        )
    return matches


def parse_mac_lines(lines, requested):
    entries = []
    seen = set()
    for line in lines:
        mac_match = MAC_TOKEN.search(str(line))
        if not mac_match:
            continue
        compact = mac_key(mac_match.group(0))
        if len(compact) != 12 or requested not in compact:
            continue
        tokens = str(line).split()
        mac_index = None
        for index, token in enumerate(tokens):
            if mac_key(token) == compact:
                mac_index = index
                break
        if mac_index is None:
            continue
        vlan = "—"
        for token in reversed(tokens[:mac_index]):
            if token.isdigit():
                vlan = token
                break
        entry_type = tokens[mac_index + 1] if mac_index + 1 < len(tokens) else "—"
        port = tokens[-1] if tokens else "—"
        identity = (compact, vlan, entry_type, port)
        if identity in seen:
            continue
        seen.add(identity)
        entries.append(
            {
                "mac": format_mac(compact),
                "vlan": vlan,
                "entry_type": entry_type,
                "port": port,
            }
        )
    return entries


def save_result(path, data):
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
    requested = mac_key(args.mac)
    if len(requested) not in (4, 12):
        raise ValueError("MAC должен содержать 4 или 12 шестнадцатеричных символов")
    if not password:
        raise ValueError("Пароль не передан в stdin.")

    result = {
        "ok": False,
        "status": "ERROR",
        "switch": args.name,
        "host": args.host,
        "user": args.user,
        "vendor": "nxos",
        "requested_mac": args.mac,
        "matches": [],
        "l2_only": [],
        "commands": {},
        "profile": "actions-26-core-nxos-prompt-fix",
    }

    connect_timeout = os.environ.get("PORTSEC_SSH_CONNECT_TIMEOUT", "5")
    try:
        connect_timeout = max(3, min(int(connect_timeout), 15))
    except (TypeError, ValueError):
        connect_timeout = 5

    ssh_arguments = build_ssh_arguments(args.user, args.host, connect_timeout)

    child = None
    try:
        ssh_binary = os.environ.get("PORTSEC_SSH_BINARY", "/usr/bin/ssh")
        child = pexpect.spawn(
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
                SSH_FATAL_PATTERN,
                pexpect.EOF,
                pexpect.TIMEOUT,
            ],
            timeout=max(9, connect_timeout + 4),
        )
        if login_state != 0:
            tail = (child.before or "")[-1400:]
            if login_state == 2:
                raise RuntimeError("SSH negotiation error: {!r}".format(tail))
            raise RuntimeError(
                "SSH не запросил пароль или отказал до аутентификации; состояние {}; вывод: {!r}".format(
                    login_state, tail
                )
            )

        child.sendline(password)
        wait_for_nxos_prompt(child, timeout=24, wake_once=True)

        paging = "terminal length 0"
        paging_lines = run_command(child, paging, timeout=10)
        result["commands"][paging] = paging_lines

        needle = format_mac(requested) if len(requested) == 12 else requested
        arp_primary = "show ip arp vrf all | include {}".format(needle)
        arp_lines = run_command(child, arp_primary, timeout=35)
        result["commands"][arp_primary] = arp_lines
        if command_has_error(arp_lines):
            # Some older NX-OS releases are less friendly to filtered VRF-all
            # syntax. Retry the same read-only table without the pipe before
            # falling back to the default VRF only.
            arp_all = "show ip arp vrf all"
            arp_lines = run_command(child, arp_all, timeout=60)
            result["commands"][arp_all] = arp_lines
            if command_has_error(arp_lines):
                arp_fallback = "show ip arp | include {}".format(needle)
                arp_lines = run_command(child, arp_fallback, timeout=35)
                result["commands"][arp_fallback] = arp_lines

        arp_matches = parse_arp_lines(arp_lines, requested)

        mac_search = "show mac address-table | include {}".format(needle)
        mac_lines = run_command(child, mac_search, timeout=35)
        result["commands"][mac_search] = mac_lines
        l2_entries = [] if command_has_error(mac_lines) else parse_mac_lines(mac_lines, requested)

        by_mac = {}
        for entry in l2_entries:
            by_mac.setdefault(mac_key(entry["mac"]), []).append(entry)

        for match in arp_matches:
            match["l2_entries"] = by_mac.get(mac_key(match["mac"]), [])

        arp_mac_keys = set(mac_key(item["mac"]) for item in arp_matches)
        result["l2_only"] = [
            item for item in l2_entries
            if mac_key(item["mac"]) not in arp_mac_keys
        ]
        result["matches"] = arp_matches
        result["status"] = "FOUND" if arp_matches else ("L2_ONLY" if l2_entries else "NOT_FOUND")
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
