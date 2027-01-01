#!/usr/bin/env python3

import portsec_profile_pin
import argparse
import json
import os
import re
import sys
import time

import pexpect

# ACTIONS-89 FAST LOOKUP v3: MAC suffix correctness, grouped port lookups,
# bounded Expect search window, input validation and EXOS error detection.
# Only read-only CLI operations; automatic fallback for unsupported port lists.


PROMPT = (
    r"(?m)^\r*[^\r\n]*[>#][ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)

MAC_PATTERN = re.compile(
    r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$",
    re.IGNORECASE,
)

PORT_PATTERN = re.compile(
    r"^(?:\d+:)?\d+$",
)

EXOS_ERROR_PATTERN = re.compile(
    r"(?i)^\s*(?:error(?:\s|:)|unknown command|invalid (?:input|command|port)|"
    r"syntax error|%\s*(?:error|invalid|unrecognized))"
)


def rejected_command(lines):
    return any(EXOS_ERROR_PATTERN.search(str(line)) for line in lines)


def validate_mac(value):
    # A 4-digit suffix, or a full MAC in one of the usual operator formats.
    value = str(value).strip()
    if re.fullmatch(r"[0-9a-fA-F]{4}", value):
        return value.lower()
    if re.fullmatch(r"[0-9a-fA-F]{12}", value):
        return value.lower()
    if re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", value):
        return value.replace(":", "").lower()
    if re.fullmatch(r"[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5}", value):
        return value.replace("-", "").lower()
    if re.fullmatch(r"[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2}", value):
        return value.replace(".", "").lower()
    return None


def port_list_groups(ports):
    # Keep the EXOS command below a conservative length, even on large stacks.
    groups, current = [], []
    for port in ports:
        candidate = current + [port]
        if current and (len(candidate) > 8 or len(",".join(candidate)) > 96):
            groups.append(current)
            current = [port]
        else:
            current = candidate
    if current:
        groups.append(current)
    return groups


def batch_covers_search(batch_lines, wanted_entries, group):
    # A device rejecting the port-list must never silently yield NOT_FOUND.
    if rejected_command(batch_lines):
        return False
    batch_entries = set(normalize_fdb(batch_lines))
    # If a MAC has aged out between requests, transparently retry per-port.
    expected = set(entry for entry in wanted_entries if entry.split()[-1] in group)
    return bool(expected) and expected.issubset(batch_entries)


def split_batch_lines(lines, port):
    # Keep the previous per-port commands[] contract, even with one device call.
    return [line for line in lines if any(
        entry.split()[-1] == port for entry in normalize_fdb([line])
    )]


def clean_lines(text, command):
    text = text.replace("\r", "")
    lines = [line.rstrip() for line in text.splitlines()]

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


# PORT_SHIELD_EXTREME_SUFFIX_FIX_R1
# EXOS 16.2 show fdb returns a MAC table plus a Total summary. Do not equate
# Total with row count: one MAC can occur in multiple VLANs.
def select_fdb_suffix(lines, suffix):
    if not re.fullmatch(r"[0-9a-f]{4}", suffix):
        raise ValueError("Некорректный суффикс MAC")
    header = False
    total = None
    rows = 0
    matched = []
    for value in lines:
        line = str(value)
        if re.search(r"(?i)--\s*more\s*--|press\s+(?:any\s+key|space)", line):
            raise RuntimeError("FDB ExtremeXOS получена не полностью")
        if re.match(r"(?i)^\s*MAC\b.*\bVLAN\b.*\bFlags\b", line):
            if header or total is not None:
                raise RuntimeError("Неоднозначный формат таблицы FDB ExtremeXOS")
            header = True
            continue
        footer = re.match(r"(?i)^\s*Total\s*:\s*(\d+)\b", line)
        if footer:
            if not header or total is not None:
                raise RuntimeError("Неоднозначный итог FDB ExtremeXOS")
            total = int(footer.group(1))
            continue
        parts = line.split()
        if not parts or not MAC_PATTERN.fullmatch(parts[0]):
            continue
        if not header or total is not None:
            raise RuntimeError("Нарушена структура таблицы FDB ExtremeXOS")
        rows += 1
        if mac_key(parts[0]).endswith(suffix):
            matched.append(line)
    if not header or total is None or rows < total or (total == 0 and rows):
        raise RuntimeError("Полнота таблицы FDB ExtremeXOS не подтверждена")
    return matched


def normalize_fdb(lines):
    entries = []

    for line in lines:
        parts = str(line).split()

        if len(parts) < 5:
            continue

        if not MAC_PATTERN.match(parts[0]):
            continue

        mac = parts[0].lower()
        vlan_token = parts[1]

        vlan_match = re.search(
            r"\((\d+)\)$",
            vlan_token,
        )

        vlan = (
            vlan_match.group(1)
            if vlan_match
            else vlan_token
        )

        flag_characters = "".join(
            parts[3:-1]
        ).lower()

        if "b" in flag_characters:
            entry_type = "blackhole"
        elif "l" in flag_characters:
            entry_type = "lockdown"
        elif "d" in flag_characters:
            entry_type = "dynamic"
        elif "p" in flag_characters:
            entry_type = "permanent"
        elif "s" in flag_characters:
            entry_type = "static"
        else:
            entry_type = "fdb"

        port_token = parts[-1]
        port_match = re.match(
            r"^((?:\d+:)?\d+)(?:\([^)]*\))?$",
            port_token,
        )

        if not port_match:
            continue

        port = port_match.group(1)

        entries.append(
            "{} {} {} {}".format(
                vlan,
                mac,
                entry_type,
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
    return ":".join(
        compact_mac[index:index + 2]
        for index in range(
            0,
            len(compact_mac),
            2,
        )
    )


def run_command(child, command, timeout):
    started = time.monotonic()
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

    elapsed = int((time.monotonic() - started) * 1000)
    print("EXTREME CMD: {} = {} ms".format(command, elapsed), file=sys.stderr)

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
    if rejected_command(lines) and not command.startswith("show fdb ports "):
        raise RuntimeError("ExtremeXOS отклонил команду {!r}: {!r}".format(
            command, lines[-4:]))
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

    password = ""
    compact_mac = validate_mac(args.mac)

    operation_started = time.monotonic()
    timings = {}
    result = {
        "ok": False,
        "status": "ERROR",
        "switch": args.name,
        "host": args.host,
        "user": args.user,
        "vendor": "extreme",
        "requested_mac": args.mac,
        "commands": {},
    }

    if compact_mac is None:
        result["error"] = (
            "MAC должен содержать 4 или 12 "
            "шестнадцатеричных символов"
        )
        save_result(args.output, result)
        return 2

    password = sys.stdin.readline().rstrip("\r\n")
    formatted_mac = format_mac(compact_mac)

    if len(compact_mac) == 12:
        fdb_command = "show fdb " + formatted_mac
    else:
        fdb_command = "show fdb"

    ssh_arguments = [
        "-tt",
        "-o",
        "ConnectTimeout=4",
        "-o",
        "PreferredAuthentications=password,keyboard-interactive",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "GSSAPIAuthentication=no",
        "-o",
        "NumberOfPasswordPrompts=1",
        "-o",
        "HostKeyAlgorithms=+ssh-rsa",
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
            maxread=65536,
            searchwindowsize=8192,
        )
        child.delaybeforesend = 0.05
        timings["ssh_spawn_ms"] = int(
            (time.monotonic() - operation_started) * 1000
        )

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
                "SSH не запросил пароль или отказал "
                "до аутентификации; состояние {}".format(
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
            output_tail = (child.before or "")[-1200:]
            raise RuntimeError(
                "После пароля не получено приглашение "
                "ExtremeXOS; состояние {}; вывод: {!r}".format(
                    authentication_state,
                    output_tail,
                )
            )

        timings["ssh_ready_ms"] = int(
            (time.monotonic() - operation_started) * 1000
        )
        # Keep the 50ms password send guard; after prompt detection, avoid
        # an artificial 50ms wait before every read-only CLI command.
        child.delaybeforesend = 0.0

        paging_command = "disable clipaging"
        stage_started = time.monotonic()
        result["current_command"] = paging_command
        result["commands"][paging_command] = run_command(
            child,
            paging_command,
            timeout=15,
        )
        timings["paging_ms"] = int((time.monotonic() - stage_started) * 1000)

        stage_started = time.monotonic()
        result["current_command"] = fdb_command
        if len(compact_mac) == 4:
            try:
                full_fdb_lines = run_command(child, fdb_command, timeout=45)
            except Exception:
                raise RuntimeError("Не удалось получить полную FDB ExtremeXOS") from None
            # Only matching rows enter the existing result contract; do not export
            # the full FDB to the browser or keep it in commands[].
            result["commands"][fdb_command] = select_fdb_suffix(full_fdb_lines, compact_mac)
            del full_fdb_lines
        else:
            result["commands"][fdb_command] = run_command(
                child,
                fdb_command,
                timeout=45,
            )
        timings["fdb_search_ms"] = int((time.monotonic() - stage_started) * 1000)

        raw_fdb_lines = result["commands"][fdb_command]
        # A matching MAC with an unrecognized port is not "NOT_FOUND".
        # EXOS output can contain LAG/virtual/port-list variants.
        for raw_line in raw_fdb_lines:
            parts = raw_line.split()
            if not parts or not MAC_PATTERN.fullmatch(parts[0]):
                continue
            raw_key = mac_key(parts[0])
            if (raw_key == compact_mac if len(compact_mac) == 12
                    else raw_key.endswith(compact_mac)):
                if not normalize_fdb([raw_line]):
                    raise RuntimeError(
                        "Найден MAC, но формат порта ExtremeXOS не распознан: {!r}".format(
                            raw_line[-220:]))
        search_entries = normalize_fdb(raw_fdb_lines)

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
                if mac_key(line.split()[1]).endswith(compact_mac)
            ]

        mac_entries = unique_lines(mac_entries)
        ports = []

        for line in mac_entries:
            port = line.split()[-1]

            if (
                PORT_PATTERN.match(port)
                and port not in ports
            ):
                ports.append(port)

        if mac_entries and not ports:
            raise RuntimeError(
                "Найдены FDB-записи, но не удалось "
                "определить физический порт"
            )

        port_entries = []
        stage_started = time.monotonic()
        timings["port_query_count"] = len(ports)

        timings["port_cli_queries"] = 0
        timings["batched_queries"] = 0
        timings["batch_fallbacks"] = 0
        # Grouping is enabled by default but can be disabled without a patch.
        use_batches = os.environ.get("PORTSEC_EXOS_PORT_BATCH", "1") != "0"
        for group in port_list_groups(ports):
            if use_batches and len(group) > 1:
                command = "show fdb ports " + ",".join(group)
                result["current_command"] = command
                batch_lines = run_command(child, command, timeout=60)
                timings["port_cli_queries"] += 1
                timings["batched_queries"] += 1
                if batch_covers_search(batch_lines, mac_entries, group):
                    # Preserve the original per-port commands[] JSON keys.
                    for port in group:
                        port_command = "show fdb ports " + port
                        port_lines = split_batch_lines(batch_lines, port)
                        result["commands"][port_command] = port_lines
                        port_entries.extend(normalize_fdb(port_lines))
                    continue
                timings["batch_fallbacks"] += 1
                print("EXTREME BATCH: fallback to individual ports", file=sys.stderr)
            for port in group:
                port_command = "show fdb ports " + port
                result["current_command"] = port_command
                port_lines = run_command(child, port_command, timeout=60)
                timings["port_cli_queries"] += 1
                if rejected_command(port_lines):
                    raise RuntimeError("ExtremeXOS отклонил команду {!r}: {!r}".format(
                        port_command, port_lines[-4:]))
                result["commands"][port_command] = port_lines
                port_entries.extend(normalize_fdb(port_lines))

        timings["port_details_ms"] = int(
            (time.monotonic() - stage_started) * 1000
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

        if result["is_blackholed"]:
            result["status"] = "BLACKHOLE"
        elif mac_entries:
            result["status"] = "FOUND"
        else:
            result["status"] = "NOT_FOUND"

        result["ok"] = True
        result.pop("current_command", None)

        # All replies have been collected. Let finally close this client;
        # do not spend another half-second waiting for remote SSH logout.

    except KeyboardInterrupt:
        result["error"] = "Тест прерван пользователем"

    except Exception as error:
        error_text = "{}: {}".format(type(error).__name__, error)
        if password:
            error_text = error_text.replace(password, "[REDACTED]")
        result["error"] = error_text

    finally:
        if child is not None and child.isalive():
            child.close(force=True)

        timings["total_ms"] = int(
            (time.monotonic() - operation_started) * 1000
        )
        result["timings_ms"] = timings
        save_result(args.output, result)

    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
