#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ACTIONS-60 read-only switch inventory/port snapshot collector.
ACTIONS-62: Huawei all VLANs in SWITCH MAP
ACTIONS-63: Huawei VLAN tagged/untagged labels in SWITCH MAP.
ACTIONS-66: Extreme VLAN/FDB flags + fast SWITCH MAP collection.
ACTIONS-68: Extreme no-refresh snapshot + prompt recovery + timings."""
from __future__ import print_function
import portsec_profile_pin

import argparse
import json
import os
import re
import sys
import time

import pexpect

PROMPT = r"(?m)(?:<[^>\r\n]+>|\[[^\]\r\n]+\]|[^\r\n]+[>#])\s*$"
MAC_DOT = re.compile(r"(?i)\b[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}\b")
MAC_DASH = re.compile(r"(?i)\b[0-9a-f]{4}(?:-[0-9a-f]{4}){2}\b")
MAC_COLON = re.compile(r"(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def clean_mac(value):
    compact = re.sub(r"[^0-9a-f]", "", str(value).lower())
    if len(compact) != 12:
        return ""
    return "{}.{}.{}".format(compact[:4], compact[4:8], compact[8:])


def canonical_port(value):
    value = str(value or "").strip().rstrip(",")
    replacements = (
        (r"(?i)^FastEthernet", "Fa"),
        (r"(?i)^GigabitEthernet", "Gi"),
        (r"(?i)^GE(?=\d)", "Gi"),
        (r"(?i)^TenGigabitEthernet", "Te"),
        (r"(?i)^TwentyFiveGigE", "Twe"),
        (r"(?i)^FortyGigabitEthernet", "Fo"),
        (r"(?i)^Ethernet", "Eth"),
        (r"(?i)^XGigabitEthernet", "XGE"),
        (r"(?i)^10GE", "XGE"),
    )
    for pattern, replacement in replacements:
        value = re.sub(pattern, replacement, value)
    return value


def is_physical_port(value):
    port = canonical_port(value)
    return bool(re.match(
        r"(?i)^(?:Fa|Gi|Te|Twe|Fo|Eth|GE|XGE|[0-9]+(?::[0-9]+)?|[0-9]+(?:/[0-9]+){1,2})",
        port,
    )) and not re.match(r"(?i)^(?:Vlan|Vl|Lo|Loop|Po|Port-channel|Eth-Trunk)", port)


def unique(values):
    result = []
    seen = set()
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def command_error(lines):
    text = "\n".join(lines).lower()
    needles = (
        "% invalid input", "% incomplete command", "% ambiguous command",
        "error: unrecognized command", "unrecognized command",
        "wrong parameter", "too many parameters", "unknown command",
    )
    return any(item in text for item in needles)


def clean_lines(text, command):
    lines = []
    command_norm = command.strip().lower()
    for raw in str(text or "").replace("\r", "").split("\n"):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower() == command_norm:
            continue
        if re.match(PROMPT, stripped):
            continue
        if stripped.startswith("Warning: Permanently added"):
            continue
        lines.append(line)
    return lines


def connect(host, user, password, vendor, known_hosts=None, force_pin=None):
    ssh_binary = "/usr/bin/ssh" if known_hosts else os.environ.get("PORTSEC_SSH_BINARY", "/usr/bin/ssh")
    args = [
        "-tt",
        "-o", "ConnectTimeout=6",
    ]
    if str(vendor).lower() == "cisco":
        # Same legacy profile as the existing PortSec Cisco adapter: required
        # by old Catalyst 2950/2960 generations on this installation.
        args.extend([
            "-o", "KexAlgorithms=+diffie-hellman-group1-sha1",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-o", "Ciphers=+aes128-cbc,3des-cbc",
        ])
    else:
        args.extend([
            "-o", "KexAlgorithms=+diffie-hellman-group14-sha1",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
        ])
    args.extend([
        "-o", "PreferredAuthentications=password,keyboard-interactive",
        "-o", "PubkeyAuthentication=no",
        "-o", ("StrictHostKeyChecking=accept-new" if str(known_hosts).endswith('.known-hosts') else "StrictHostKeyChecking=yes") if known_hosts else "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=" + (str(known_hosts) if known_hosts else "/dev/null"),
        "-o", "LogLevel=ERROR",
        "{}@{}".format(user, host),
    ])
    if known_hosts:
        args[-1:-1] = ["-o", "NumberOfPasswordPrompts=1"]
        args[-1:-1] = ["-o", "GlobalKnownHostsFile="+("/etc/portsec/sticky-production-known-hosts" if str(known_hosts).endswith('.known-hosts') else "/dev/null"), "-o", "UpdateHostKeys=no"]
    child = portsec_profile_pin.spawn(pexpect, 
        ssh_binary,
        args,
        encoding="utf-8",
        codec_errors="replace",
        timeout=30, profile_pin=force_pin, profile_host=host,
    )
    child.delaybeforesend = 0.04
    state = child.expect([
        r"(?i)password:\s*",
        r"(?i)permission denied",
        pexpect.EOF,
        pexpect.TIMEOUT,
    ], timeout=20)
    if state != 0:
        tail = (child.before or "")[-1000:]
        child.close(force=True)
        raise RuntimeError(
            "SSH login failed before password prompt; state={}; output={!r}".format(
                state, tail
            )
        )
    child.sendline(password)
    state = child.expect([
        PROMPT,
        r"(?i)permission denied",
        pexpect.EOF,
        pexpect.TIMEOUT,
    ], timeout=25)
    if state != 0:
        tail = (child.before or "")[-1000:]
        child.close(force=True)
        raise RuntimeError(
            "SSH login failed after password; state={}; output={!r}".format(
                state, tail
            )
        )
    return child


def run_command(child, command, timeout=45):
    child.sendline(command)
    child.expect(PROMPT, timeout=timeout)
    return clean_lines(child.before or "", command)


def recover_prompt(child, timeout=3):
    # A timed-out EXOS monitor command can leave the CLI in refresh mode.
    # ESC is the documented exit key; Ctrl-C is a conservative fallback.
    for control in ("\x1b", "\x03"):
        try:
            child.send(control)
            child.expect(PROMPT, timeout=timeout)
            return True
        except Exception:
            continue
    return False


def safe_run(child, command, timeout=45):
    try:
        return run_command(child, command, timeout=timeout)
    except Exception as exc:
        recovered = recover_prompt(child)
        suffix = "prompt recovered" if recovered else "prompt NOT recovered"
        return ["PORTSEC_COMMAND_ERROR: {} ({})".format(exc, suffix)]


def port_record(port):
    return {
        "port": canonical_port(port),
        "link": "UNKNOWN",
        "mode": "unknown",
        "vlans": [],
        "macs": [],
        "description": "",
        "neighbor": None,
    }


def ensure_port(ports, port):
    key = canonical_port(port)
    if not key or not is_physical_port(key):
        return None
    if key not in ports:
        ports[key] = port_record(key)
    return ports[key]


def add_mac(ports, port, mac, vlan="", entry_type=""):
    rec = ensure_port(ports, port)
    mac = clean_mac(mac)
    if rec is None or not mac:
        return
    item = {
        "mac": mac,
        "vlan": str(vlan or "").strip(),
        "type": str(entry_type or "").strip(),
    }
    if item not in rec["macs"]:
        rec["macs"].append(item)
    if item["vlan"] and item["vlan"] not in rec["vlans"]:
        rec["vlans"].append(item["vlan"])


def valid_ipv4(value):
    try:
        parts = [int(x) for x in str(value).split(".")]
        return len(parts) == 4 and all(0 <= x <= 255 for x in parts)
    except Exception:
        return False


def parse_cisco_status(lines, ports):
    states = {
        "connected", "notconnect", "disabled", "err-disabled", "inactive",
        "monitoring", "suspended", "link-faulty", "admin-down",
    }
    for line in lines:
        tokens = line.split()
        if len(tokens) < 3 or not is_physical_port(tokens[0]):
            continue
        state_index = None
        for idx in range(1, len(tokens)):
            if tokens[idx].lower() in states:
                state_index = idx
                break
        if state_index is None:
            continue
        rec = ensure_port(ports, tokens[0])
        if rec is None:
            continue
        status = tokens[state_index].lower()
        rec["link"] = "UP" if status == "connected" else "DOWN"
        rec["description"] = " ".join(tokens[1:state_index]).strip()
        if state_index + 1 < len(tokens):
            vlan = tokens[state_index + 1]
            if vlan.lower() == "trunk":
                rec["mode"] = "trunk"
            elif vlan.lower() not in ("routed", "unassigned", "--"):
                rec["mode"] = "access"
                if vlan not in rec["vlans"]:
                    rec["vlans"].append(vlan)


def parse_cisco_macs(lines, ports):
    modern = re.compile(
        r"^\s*(\S+)\s+([0-9a-f]{4}(?:\.[0-9a-f]{4}){2})\s+(\S+)\s+(\S+)\s*$",
        re.I,
    )
    legacy = re.compile(
        r"^\s*([0-9a-f]{4}(?:\.[0-9a-f]{4}){2})\s+(\S+)\s+(\S+)\s+(\S+)\s*$",
        re.I,
    )
    for line in lines:
        match = modern.match(line)
        if match:
            vlan, mac, entry_type, port = match.groups()
            add_mac(ports, port, mac, vlan, entry_type)
            continue
        match = legacy.match(line)
        if match:
            mac, entry_type, vlan, port = match.groups()
            add_mac(ports, port, mac, vlan, entry_type)


def parse_cisco_cdp(lines):
    neighbors = []
    current = {}
    def flush():
        if current.get("local_port"):
            neighbors.append(dict(current))
        current.clear()
    for raw in lines:
        line = raw.strip()
        if line.lower().startswith("device id:"):
            flush()
            current["name"] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("interface:"):
            local = line.split(":", 1)[1].split(",", 1)[0].strip()
            current["local_port"] = canonical_port(local)
        elif "ip address:" in line.lower():
            match = IPV4.search(line)
            if match and valid_ipv4(match.group(0)):
                current["management_ip"] = match.group(0)
        elif line.lower().startswith("platform:"):
            current["platform"] = line.split(":", 1)[1].split(",", 1)[0].strip()
    flush()
    return neighbors


def parse_cisco_lldp(lines):
    neighbors = []
    current = {}
    def flush():
        if current.get("local_port"):
            neighbors.append(dict(current))
        current.clear()
    for raw in lines:
        line = raw.strip()
        low = line.lower()
        if low.startswith("local intf:") or low.startswith("local interface:"):
            flush()
            current["local_port"] = canonical_port(line.split(":", 1)[1].strip())
        elif low.startswith("system name:"):
            current["name"] = line.split(":", 1)[1].strip()
        elif low.startswith("management address:") or low.startswith("management address ipv4:"):
            match = IPV4.search(line)
            if match and valid_ipv4(match.group(0)):
                current["management_ip"] = match.group(0)
        elif low.startswith("port id:"):
            current["remote_port"] = line.split(":", 1)[1].strip()
    flush()
    return neighbors


def parse_huawei_interfaces(lines, ports):
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("Interface") or line.startswith("PHY"):
            continue
        tokens = line.split()
        if len(tokens) < 2:
            continue
        port = tokens[0]
        if not is_physical_port(port):
            continue
        rec = ensure_port(ports, port)
        state = tokens[1].lower()
        rec["link"] = "UP" if state in ("up", "up(s)", "up(b)") else "DOWN"
        # Huawei interface brief descriptions, when present, are normally the tail.
        if len(tokens) > 6:
            rec["description"] = " ".join(tokens[6:]).strip()


def _vlan_intervals(values):
    intervals = []
    for raw in values:
        value = str(raw or "").strip().strip(",")
        match = re.fullmatch(r"(\d{1,4})(?:-(\d{1,4}))?", value)
        if not match:
            continue
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if start < 1 or end < 1 or start > 4094 or end > 4094:
            continue
        if end < start:
            start, end = end, start
        intervals.append((start, end))
    intervals.sort()
    merged = []
    for start, end in intervals:
        if not merged or start > merged[-1][1] + 1:
            merged.append([start, end])
        else:
            merged[-1][1] = max(merged[-1][1], end)
    return merged


def compact_vlan_specs(values):
    return [
        str(start) if start == end else "{}-{}".format(start, end)
        for start, end in _vlan_intervals(values)
    ]


def add_huawei_vlan(rec, value):
    value = str(value or "").strip().strip(",")
    if not re.fullmatch(r"\d{1,4}(?:-\d{1,4})?", value):
        return
    rec["vlans"] = compact_vlan_specs(list(rec.get("vlans") or []) + [value])


def parse_huawei_port_vlan(lines, ports):
    current = None
    for raw in lines:
        tokens = raw.split()
        if not tokens:
            continue
        if is_physical_port(tokens[0]):
            current = ensure_port(ports, tokens[0])
            if current is None:
                continue
            low = [x.lower() for x in tokens]
            mode = ""
            for candidate in ("trunk", "hybrid", "access", "auto"):
                if candidate in low:
                    mode = candidate
                    break
            if mode:
                current["mode"] = mode
            start = low.index(mode) + 1 if mode in low else 1
            vlan_tokens = tokens[start:]
        elif current is not None:
            vlan_tokens = tokens
        else:
            continue
        for token in vlan_tokens:
            add_huawei_vlan(current, token)


HUAWEI_VLAN_PORT = re.compile(
    r"(?i)\b(?:GigabitEthernet|XGigabitEthernet|Ethernet|Eth|GE|XGE|"
    r"10GE|25GE|40GE|100GE)\d+(?:/\d+)+\b"
)


def _huawei_vlan_ports(segment):
    return HUAWEI_VLAN_PORT.findall(segment or "")


def _huawei_membership(rec):
    value = rec.get("_huawei_vlan_membership")
    if not isinstance(value, dict):
        value = {}
        rec["_huawei_vlan_membership"] = value
    return value


def add_huawei_vlan_membership(rec, vlan, tag):
    try:
        vlan_id = int(str(vlan).strip())
    except (TypeError, ValueError):
        return
    if not 1 <= vlan_id <= 4094:
        return
    label = "tagged" if str(tag).upper() == "TG" else "untagged"
    labels = _huawei_membership(rec).setdefault(str(vlan_id), [])
    if label not in labels:
        labels.append(label)


def format_huawei_vlan_membership(rec):
    membership = rec.get("_huawei_vlan_membership") or {}
    rendered = []
    for vlan in sorted(membership, key=lambda value: int(value)):
        labels = membership.get(vlan) or []
        ordered = [name for name in ("untagged", "tagged") if name in labels]
        if ordered:
            rendered.append("{} ({})".format(vlan, "/".join(ordered)))
    return rendered


def finalize_huawei_vlans(ports):
    for rec in ports.values():
        rendered = format_huawei_vlan_membership(rec)
        if rendered:
            rec["vlans"] = rendered
        else:
            rec["vlans"] = compact_vlan_specs(rec.get("vlans", []))
        rec.pop("_huawei_vlan_membership", None)


def _huawei_membership(rec):
    value = rec.get("_huawei_vlan_membership")
    if not isinstance(value, dict):
        value = {}
        rec["_huawei_vlan_membership"] = value
    return value


def add_huawei_vlan_membership(rec, vlan, tag):
    try:
        vlan_id = int(str(vlan).strip())
    except (TypeError, ValueError):
        return
    if not 1 <= vlan_id <= 4094:
        return
    label = "tagged" if str(tag).upper() == "TG" else "untagged"
    labels = _huawei_membership(rec).setdefault(str(vlan_id), [])
    if label not in labels:
        labels.append(label)


def format_huawei_vlan_membership(rec):
    membership = rec.get("_huawei_vlan_membership") or {}
    rendered = []
    for vlan in sorted(membership, key=lambda value: int(value)):
        labels = membership.get(vlan) or []
        ordered = [name for name in ("untagged", "tagged") if name in labels]
        if ordered:
            rendered.append("{} ({})".format(vlan, "/".join(ordered)))
    return rendered


def finalize_huawei_vlans(ports):
    for rec in ports.values():
        rendered = format_huawei_vlan_membership(rec)
        if rendered:
            rec["vlans"] = rendered
        else:
            rec["vlans"] = compact_vlan_specs(rec.get("vlans", []))
        rec.pop("_huawei_vlan_membership", None)


def parse_huawei_vlan_membership(lines, ports):
    """Merge exact TG/UT membership from display vlan[ brief]."""
    current_vlan = ""
    current_tag = ""
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        row = re.match(r"^(\d{1,4})\s+", line)
        if row:
            vlan = int(row.group(1))
            if 1 <= vlan <= 4094:
                current_vlan = str(vlan)
                current_tag = ""
            else:
                current_vlan = ""
                continue
        if not current_vlan:
            continue
        parts = re.split(r"\b(TG|UT)\s*:\s*", line, flags=re.I)
        if len(parts) > 1:
            index = 1
            while index + 1 < len(parts):
                current_tag = parts[index].upper()
                segment = parts[index + 1]
                for port in _huawei_vlan_ports(segment):
                    rec = ensure_port(ports, port)
                    if rec is not None:
                        add_huawei_vlan_membership(rec, current_vlan, current_tag)
                        if current_tag == "TG" and rec.get("mode") == "unknown":
                            rec["mode"] = "trunk"
                index += 2
        elif current_tag:
            for port in _huawei_vlan_ports(line):
                rec = ensure_port(ports, port)
                if rec is not None:
                    add_huawei_vlan_membership(rec, current_vlan, current_tag)
                    if current_tag == "TG" and rec.get("mode") == "unknown":
                        rec["mode"] = "trunk"


def huawei_port_from_tokens(tokens):
    for token in tokens:
        value = token.strip("(),")
        if re.match(r"(?i)^(?:GE|XGE|Eth|Ethernet|GigabitEthernet|XGigabitEthernet)\d", value):
            return value
    return ""


def parse_huawei_macs(lines, ports):
    for raw in lines:
        match = MAC_DASH.search(raw)
        if not match:
            continue
        tokens = raw.split()
        port = huawei_port_from_tokens(tokens)
        if not port:
            continue
        vlan = ""
        entry_type = ""
        for token in tokens:
            clean = token.strip("(),")
            if clean.isdigit() and clean != "0":
                vlan = clean
                break
        for token in tokens:
            if token.lower() in ("dynamic", "static", "sticky", "blackhole", "secure"):
                entry_type = token
                break
        add_mac(ports, port, match.group(0), vlan, entry_type)


def parse_huawei_lldp(lines):
    neighbors = []
    current = {}
    def flush():
        if current.get("local_port"):
            neighbors.append(dict(current))
        current.clear()
    for raw in lines:
        line = raw.strip()
        low = line.lower()
        head = re.match(r"(?i)^([A-Za-z-]+\d+(?:/\d+)+)\s+has\s+\d+\s+neighbor", line)
        if head:
            flush()
            current["local_port"] = canonical_port(head.group(1))
        elif low.startswith("local port") or low.startswith("local interface"):
            value = line.split(":", 1)[-1].strip()
            if value:
                if current.get("local_port"):
                    flush()
                current["local_port"] = canonical_port(value)
        elif low.startswith("system name"):
            current["name"] = line.split(":", 1)[-1].strip()
        elif "management address" in low:
            match = IPV4.search(line)
            if match and valid_ipv4(match.group(0)):
                current["management_ip"] = match.group(0)
        elif low.startswith("port id"):
            current["remote_port"] = line.split(":", 1)[-1].strip()
    flush()
    return neighbors


def parse_extreme_ports(lines, ports):
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        tokens = line.split()
        if not tokens or not re.match(r"^\d+(?::\d+)?$", tokens[0]):
            continue
        rec = ensure_port(ports, tokens[0])
        if rec is None:
            continue

        # `show ports configuration no-refresh` on EXOS uses compact states:
        # Port State: E/D; Link State: A(active)/R(ready)/NP/L(loopback).
        if len(tokens) >= 4 and tokens[1].lower().startswith("vr-"):
            port_state = tokens[2].upper()
            link_state = tokens[3].upper()
            if port_state == "D":
                rec["link"] = "DOWN"
            elif link_state in ("A", "L"):
                rec["link"] = "UP"
            elif link_state in ("R", "NP"):
                rec["link"] = "DOWN"
            continue

        # Compatibility fallback for other EXOS textual port outputs.
        low = [x.lower() for x in tokens]
        if "active" in low or "up" in low:
            rec["link"] = "UP"
        elif "ready" in low or "disabled" in low or "down" in low:
            rec["link"] = "DOWN"


def _extreme_membership(rec):
    value = rec.get("_extreme_vlan_membership")
    if not isinstance(value, dict):
        value = {}
        rec["_extreme_vlan_membership"] = value
    return value


def add_extreme_vlan_membership(rec, vlan, tag):
    vlan = str(vlan or "").strip()
    if not vlan.isdigit() or not 1 <= int(vlan) <= 4094:
        return
    label = "tagged" if str(tag).lower() == "tagged" else "untagged"
    labels = _extreme_membership(rec).setdefault(str(int(vlan)), [])
    if label not in labels:
        labels.append(label)


def _expand_extreme_port_spec(value):
    value = str(value or "").strip().lstrip("*")
    value = re.sub(r"[^0-9:\-/].*$", "", value)
    if not value:
        return []
    if "-" not in value:
        return [value] if re.fullmatch(r"\d+(?::\d+)?", value) else []
    left, right = value.split("-", 1)
    if re.fullmatch(r"\d+", left) and re.fullmatch(r"\d+", right):
        a, b = int(left), int(right)
        if 0 < a <= b <= 1024:
            return [str(x) for x in range(a, b + 1)]
        return []
    m1 = re.fullmatch(r"(\d+):(\d+)", left)
    m2 = re.fullmatch(r"(\d+):(\d+)", right)
    if m1 and m2 and m1.group(1) == m2.group(1):
        slot = m1.group(1)
        a, b = int(m1.group(2)), int(m2.group(2))
        if 0 < a <= b <= 1024:
            return ["{}:{}".format(slot, x) for x in range(a, b + 1)]
    return []


def _extreme_ports_from_segment(segment):
    segment = re.sub(r"\([^)]*\)", "", str(segment or ""))
    result = []
    for token in re.split(r"[\s,]+", segment):
        for port in _expand_extreme_port_spec(token):
            if port not in result:
                result.append(port)
    return result


def _extreme_fdb_flags(text):
    compact = "".join(str(text or "").split())
    result = []
    mapping = (
        ("d", "dynamic"),
        ("s", "static"),
        ("p", "permanent"),
        ("l", "lockdown"),
        ("L", "lockdown-timeout"),
        ("B", "egress-blackhole"),
        ("b", "ingress-blackhole"),
        ("D", "drop"),
        ("v", "mac-vlan"),
    )
    for flag, label in mapping:
        if flag in compact and label not in result:
            result.append(label)
    return result


def _add_extreme_mac(ports, port, mac, vlan, flags):
    rec = ensure_port(ports, port)
    normalized = clean_mac(mac)
    if rec is None or not normalized:
        return
    item = {
        "mac": normalized,
        "vlan": str(vlan or "").strip(),
        "type": "",
        "flags": list(flags or []),
    }
    for existing in rec["macs"]:
        if existing.get("mac") == item["mac"] and existing.get("vlan") == item["vlan"]:
            old = existing.get("flags") or []
            for flag in item["flags"]:
                if flag not in old:
                    old.append(flag)
            existing["flags"] = old
            return
    rec["macs"].append(item)
    if item["vlan"] and item["vlan"] not in rec["vlans"]:
        rec["vlans"].append(item["vlan"])


def parse_extreme_fdb(lines, ports):
    for raw in lines:
        match = MAC_COLON.search(raw) or MAC_DASH.search(raw) or MAC_DOT.search(raw)
        if not match:
            continue
        tag = re.search(r"\((\d{1,4})\)", raw[match.end():])
        vlan = tag.group(1) if tag else ""
        tail_start = match.end() + (tag.end() if tag else 0)
        tail = raw[tail_start:].split()
        port = ""
        port_idx = -1
        for idx in range(len(tail) - 1, -1, -1):
            value = tail[idx].strip("*(),")
            if re.fullmatch(r"(?:\d{1,2}:)?\d{1,3}", value):
                port = value
                port_idx = idx
                break
        if not port:
            continue
        flags_start = 1 if tail and re.fullmatch(r"\d{1,6}", tail[0]) else 0
        flags_text = " ".join(tail[flags_start:port_idx]) if port_idx > flags_start else ""
        _add_extreme_mac(ports, port, match.group(0), vlan, _extreme_fdb_flags(flags_text))


def parse_extreme_vlan(lines, ports):
    current_vlan = ""
    current_tag = ""
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        tag = re.search(r"(?i)802\.1Q\s+Tag\s*:?\s*(\d{1,4})", line)
        if tag:
            vlan = int(tag.group(1))
            current_vlan = str(vlan) if 1 <= vlan <= 4094 else ""
            current_tag = ""
            continue
        marker = re.match(
            r"(?i)^(Untag(?:ged\s+Ports)?|Tag(?:ged\s+Ports)?)\s*:\s*(.*)$",
            line,
        )
        if marker and current_vlan:
            current_tag = "untagged" if marker.group(1).lower().startswith("untag") else "tagged"
            segment = marker.group(2)
        elif current_vlan and current_tag and re.match(r"^\s*\*?\d", raw):
            segment = line
        else:
            continue
        for port in _extreme_ports_from_segment(segment):
            rec = ensure_port(ports, port)
            if rec is None:
                continue
            add_extreme_vlan_membership(rec, current_vlan, current_tag)


def finalize_extreme_vlans(ports):
    for rec in ports.values():
        membership = rec.get("_extreme_vlan_membership") or {}
        if membership:
            rendered = []
            has_tagged = False
            for vlan in sorted(membership, key=lambda value: int(value)):
                labels = membership.get(vlan) or []
                ordered = [name for name in ("untagged", "tagged") if name in labels]
                if "tagged" in ordered:
                    has_tagged = True
                if ordered:
                    rendered.append("{} ({})".format(vlan, "/".join(ordered)))
            if rendered:
                rec["vlans"] = rendered
            if has_tagged:
                rec["mode"] = "trunk"
            elif rec.get("mode") == "unknown" and rendered:
                rec["mode"] = "access"
        rec.pop("_extreme_vlan_membership", None)


def parse_extreme_lldp(lines):
    neighbors = []
    current = {}
    def flush():
        if current.get("local_port"):
            neighbors.append(dict(current))
        current.clear()

    for raw in lines:
        line = raw.strip()
        low = line.lower()
        if low.startswith("lldp port ") and " detected " in low:
            if current.get("local_port"):
                flush()
            match = re.match(r"(?i)^LLDP\s+Port\s+(\S+)\s+detected", line)
            if match:
                current["local_port"] = canonical_port(match.group(1))
        elif low.startswith("local port") or low.startswith("local interface"):
            if current.get("local_port"):
                flush()
            current["local_port"] = canonical_port(line.split(":", 1)[-1].strip())
        elif "system name" in low:
            value = line.split(":", 1)[-1].strip().strip('"')
            if value and value.lower() != "not-advertised":
                current["name"] = value
        elif "management address" in low:
            match = IPV4.search(line)
            if match and valid_ipv4(match.group(0)):
                current["management_ip"] = match.group(0)
        elif low.startswith("port id") or low.startswith("remote port"):
            current["remote_port"] = line.split(":", 1)[-1].strip().strip('"')

        # Summary output: Port Chassis-ID Port-ID TTL Age System-Name
        if not current and re.match(r"^\d+(?::\d+)?\s+", line):
            parts = line.split()
            if len(parts) >= 5:
                local = parts[0]
                remote_port = parts[2]
                name = " ".join(parts[5:]).strip() if len(parts) > 5 else ""
                item = {"local_port": canonical_port(local), "remote_port": remote_port}
                if name and name.lower() != "not-advertised":
                    item["name"] = name
                neighbors.append(item)
    flush()
    return neighbors


def merge_neighbors(ports, neighbors):
    seen = set()
    for neighbor in neighbors:
        port = canonical_port(neighbor.get("local_port", ""))
        rec = ensure_port(ports, port)
        if rec is None:
            continue
        key = (port, neighbor.get("name", ""), neighbor.get("management_ip", ""))
        if key in seen:
            continue
        seen.add(key)
        if rec.get("neighbor") is None:
            rec["neighbor"] = neighbor


def finalize_ports(ports):
    result = []
    def port_sort(value):
        # ACTIONS-90-V9-RUNTIME: mixed-family-port-sort
        # Numeric and text chunks must have a consistent comparable type.
        # Huawei may expose both Gi... and 25GE/40GE/100GE... interfaces.
        chunks = re.findall(r"\d+|\D+", value)
        key = []
        for chunk in chunks:
            key.append((0, int(chunk)) if chunk.isdigit() else (1, chunk.lower()))
        return key
    for key in sorted(ports, key=port_sort):
        rec = ports[key]
        rec["vlans"] = unique([str(x) for x in rec.get("vlans", []) if str(x)])
        rec["macs"].sort(key=lambda x: (x.get("vlan", ""), x.get("mac", "")))
        unique_macs = set(
            str(item.get("mac", "")).lower()
            for item in rec.get("macs", [])
            if item.get("mac")
        )
        rec["mac_count"] = len(unique_macs)
        rec["fdb_entry_count"] = len(rec.get("macs", []))
        rec["empty"] = rec["mac_count"] == 0
        rec["is_trunk"] = rec.get("mode") in ("trunk", "hybrid")
        result.append(rec)
    return result


def collect(child, vendor):
    ports = {}
    commands = {}
    timings = {}
    neighbors = []
    vendor = vendor.lower()

    def capture(command, timeout=25):
        started = time.monotonic()
        lines = safe_run(child, command, timeout=timeout)
        timings[command] = int((time.monotonic() - started) * 1000)
        commands[command] = lines
        return lines

    def usable(lines):
        return bool(lines) and not command_error(lines) and not any(
            "PORTSEC_COMMAND_ERROR:" in line for line in lines
        )

    if vendor == "cisco":
        capture("terminal length 0", 10)
        status_lines = capture("show interfaces status", 25)
        mac_lines = capture("show mac address-table", 25)
        if not usable(mac_lines):
            mac_lines = capture("show mac-address-table", 25)
        cdp_lines = capture("show cdp neighbors detail", 20)
        lldp_lines = capture("show lldp neighbors detail", 20)

        parse_cisco_status(status_lines, ports)
        if usable(mac_lines):
            parse_cisco_macs(mac_lines, ports)
        neighbors.extend(parse_cisco_cdp(cdp_lines))
        neighbors.extend(parse_cisco_lldp(lldp_lines))

    elif vendor == "huawei":
        capture("screen-length 0 temporary", 10)
        interface_lines = capture("display interface brief", 20)
        port_vlan_lines = capture("display port vlan", 25)
        mac_lines = capture("display mac-address", 25)
        lldp_lines = capture("display lldp neighbor verbose", 20)

        parse_huawei_interfaces(interface_lines, ports)
        parse_huawei_port_vlan(port_vlan_lines, ports)
        parse_huawei_macs(mac_lines, ports)
        if "parse_huawei_vlan_membership" in globals():
            vlan_lines = capture("display vlan brief", 25)
            if not usable(vlan_lines):
                vlan_lines = capture("display vlan", 25)
            if usable(vlan_lines):
                parse_huawei_vlan_membership(vlan_lines, ports)
                if "finalize_huawei_vlans" in globals():
                    finalize_huawei_vlans(ports)
        neighbors.extend(parse_huawei_lldp(lldp_lines))

    elif vendor == "extreme":
        capture("disable clipaging", 8)
        # Never use bare `show ports`: on EXOS its default is continuous refresh.
        port_lines = capture("show ports configuration no-refresh", 15)
        vlan_lines = capture("show vlan detail", 25)
        fdb_lines = capture("show fdb", 20)
        lldp_lines = capture("show lldp neighbors detailed", 15)
        if not usable(lldp_lines):
            lldp_lines = capture("show lldp neighbors", 12)

        if usable(port_lines):
            parse_extreme_ports(port_lines, ports)
        if usable(vlan_lines):
            parse_extreme_vlan(vlan_lines, ports)
        if usable(fdb_lines):
            parse_extreme_fdb(fdb_lines, ports)
        finalize_extreme_vlans(ports)
        if usable(lldp_lines):
            neighbors.extend(parse_extreme_lldp(lldp_lines))
    else:
        raise ValueError("Unsupported vendor: {}".format(vendor))

    merge_neighbors(ports, neighbors)
    failures = []
    for command, lines in commands.items():
        if command_error(lines) or any("PORTSEC_COMMAND_ERROR:" in line for line in lines):
            failures.append(command)
    return finalize_ports(ports), failures, timings


# ACTIONS-139: optional batch configuration enrichment, never writes to CLI.
CONFIG_MAC = r"(?:[0-9a-f]{4}(?:[.-][0-9a-f]{4}){2}|[0-9a-f]{2}(?::[0-9a-f]{2}){5})"


def enrich_config_macs(ports, vendor, lines):
    by = {p['port']: p for p in ports}
    coverage = {key: 'unknown' for key in by}
    for p in ports:
        merged = {}
        for a in p['macs']:
            key = (a['mac'], a.get('vlan', ''))
            item = merged.setdefault(key, dict(a, flags=[], sources=['fdb']))
            item['flags'] = unique(item['flags'] + list(a.get('flags') or []) + ([a['type'].lower()] if a.get('type') else []))
        p['macs'] = list(merged.values())
        p['config_mac_coverage'] = 'unknown'
        p['port_security_config'] = 'unknown'
        p['security_snapshot'] = {'sticky_learning': None, 'maximum_configured': None, 'violation_configured': None}
    def add(port, mac, vlan, kind):
        p = by.get(canonical_port(port))
        if p is None:
            return
        mac = clean_mac(mac)
        vlan = str(vlan or '')
        if not mac:
            return
        item = next((a for a in p['macs'] if a['mac'] == mac and a.get('vlan', '') == vlan), None)
        if item is None:
            item = dict(mac=mac, vlan=vlan, type=kind, flags=[], sources=[])
            p['macs'].append(item)
        item['flags'] = unique(item['flags'] + [kind])
        item['sources'] = unique(item['sources'] + ['config'])
    clean = [str(x).strip() for x in lines if str(x).strip()]
    rejected = not clean or command_error(clean) or any(re.search(r'PORTSEC_COMMAND_ERROR:|permission denied|authorization failed|access denied|not authorized|unrecognized|unknown command|invalid input|error:', x, re.I) for x in clean)
    if not rejected:
        if vendor in ('cisco', 'huawei'):
            end = 'end' if vendor == 'cisco' else 'return'
            complete = clean[-1].lower() == end and not any(re.search(r'--\s*more\s*--|---- More ----', x, re.I) for x in clean)
            blocks = {}; cur = None
            for raw in lines:
                t = str(raw).strip()
                if t.startswith('interface ') and not str(raw).startswith((' ', '\t')):
                    cur = canonical_port(t.split(maxsplit=1)[1]); blocks.setdefault(cur, [])
                elif t in ('!', '#', 'end', 'return') or (t and not str(raw).startswith((' ', '\t'))):
                    cur = None
                elif cur is not None:
                    blocks[cur].append(t)
            for port, block in blocks.items():
                if port not in by:
                    continue
                p = by[port]
                coverage[port] = 'read' if complete else 'unknown'
                info = p['security_snapshot']
                if complete:
                    if vendor == 'cisco':
                        info['sticky_learning'] = 'switchport port-security mac-address sticky' in block
                        maxima = [x.split()[-1] for x in block if re.fullmatch(r'switchport port-security maximum [0-9]+', x)]
                        violations = [x.split()[-1] for x in block if re.fullmatch(r'switchport port-security violation (protect|restrict|shutdown)', x)]
                    else:
                        info['sticky_learning'] = 'port-security mac-address sticky' in block
                        maxima = [x.split()[-1] for x in block if re.fullmatch(r'port-security max-mac-num [0-9]+', x)]
                        violations = [x.split()[-1] for x in block if re.fullmatch(r'port-security protect-action (protect|restrict|shutdown)', x)]
                    if len(maxima) == 1 and len(maxima[0]) <= 9: info['maximum_configured'] = int(maxima[0])
                    if len(violations) == 1: info['violation_configured'] = violations[0]
                if vendor == 'cisco':
                    p['port_security_config'] = 'enabled' if 'switchport port-security' in block else ('not-configured' if complete else 'unknown')
                    access = next((x.split()[-1] for x in block if re.fullmatch(r'switchport access vlan \d+', x)), '')
                    voice = next((x.split()[-1] for x in block if re.fullmatch(r'switchport voice vlan \d+', x)), '')
                    if not access and p['mode'] == 'access':
                        vs = [x for x in p['vlans'] if x.isdigit()]
                        if len(vs) == 1: access = vs[0]
                    pattern = r'switchport port-security mac-address (sticky )?(' + CONFIG_MAC + r')(?: vlan (\d+|access|voice))?'
                    for line in block:
                        match = re.fullmatch(pattern, line, re.I)
                        if match:
                            sticky, mac, vlan = match.groups()
                            vlan = voice if vlan == 'voice' else access if vlan in (None, 'access') else vlan
                            add(port, mac, vlan, 'sticky' if sticky else 'secure-static')
                        elif re.match(r'switchport port-security mac-address ', line) and re.search(CONFIG_MAC, line, re.I):
                            coverage[port] = 'unknown'
                else:
                    p['port_security_config'] = 'enabled' if 'port-security enable' in block else ('not-configured' if complete else 'unknown')
                    pattern = r'port-security mac-address (sticky(?:-config)?|security) (' + CONFIG_MAC + r') vlan (\d+)'
                    for line in block:
                        match = re.fullmatch(pattern, line, re.I)
                        if match:
                            kind, mac, vlan = match.groups()
                            add(port, mac, vlan, 'sticky' if kind.startswith('sticky') else 'secure-static')
                        elif line.startswith('port-security mac-address ') and re.search(CONFIG_MAC, line, re.I):
                            coverage[port] = 'unknown'
            if vendor == 'cisco':
                for line in clean:
                    match = re.fullmatch(r'mac[- ]address-table static (' + CONFIG_MAC + r') vlan (\d+) interface (\S+(?: \d[\d/]*)?)', line, re.I)
                    if match:
                        mac, vlan, port = match.groups()
                        add(port.replace(' ', ''), mac, vlan, 'static')
        else:
            tags = {}
            for line in clean:
                match = re.fullmatch(r'configure vlan "?([\w.-]+)"? tag (\d+)', line, re.I)
                if match: tags[match[1]] = match[2]
            for p in ports:
                if len(p.get('vlans',[]))==1:
                    m=re.fullmatch(r'(\d+) \(untagged\)',p['vlans'][0])
                    names=[n for n,t in tags.items() if m and t==m[1]]
                    if len(names)==1:p['extreme_vlan_name']=names[0]
            for line in clean:
                match = re.fullmatch(r'create (?:fdb|fdbentry) (' + CONFIG_MAC + r') vlan "?([\w.-]+)"? ports (\S+)(?: tagged (\d+))?', line, re.I)
                if match:
                    mac, vlan, spec, tag = match.groups()
                    from set_sticky_scan import expand_spec
                    for port in (expand_spec(spec) or []):
                        add(port, mac, tag or tags.get(vlan, ''), 'static')
            # EXOS output completeness and absent lock-learning records are not established.
    for key, p in by.items():
        p['config_mac_coverage'] = coverage[key]
        p['macs'].sort(key=lambda a: (a.get('vlan', ''), a['mac']))
        p['fdb_entry_count'] = sum('fdb' in a['sources'] for a in p['macs'])
        p['mac_count'] = len({a['mac'] for a in p['macs']})
        p['empty'] = not p['mac_count']
        if p.get('mode')=='access':
            from set_sticky_scan import sticky_plan
            vlan=p.get('extreme_vlan_name') if vendor=='extreme' else (p['vlans'][0] if len(p['vlans'])==1 else '')
            if vendor!='extreme' and isinstance(vlan,str):
                v=re.fullmatch(r'(\d+)(?: \(untagged\))?',vlan);vlan=v[1] if v else ''
            try:
                plan=sticky_plan(vendor,p['port'],vlan,'02ff.ffff.ffff')
                plan['write']=[c.replace('02ff.ffff.ffff','<MAC>').replace('02ff-ffff-ffff','<MAC>').replace('02:ff:ff:ff:ff:ff','<MAC>') for c in plan['write']]
                p['sticky_command_plan']=plan
            except ValueError:pass
    return ports, ('unavailable' if rejected else 'read' if coverage and all(x == 'read' for x in coverage.values()) else 'partial')


def read_config_snapshot(child, vendor, command, timeout):
    # IOS/VRP prompts remain stable. Match that exact prompt rather than any
    # line ending in '#' (a description, password hash or comment can do so).
    last = getattr(child, 'after', None)
    if vendor in ('cisco', 'huawei') and isinstance(last, str) and last.strip():
        prompt = last.strip()
        try:
            child.sendline(command)
            child.expect(r'(?m)^' + re.escape(prompt) + r'[ \t]*\r?$', timeout=timeout)
            return clean_lines(child.before or '', command)
        except Exception:
            recover_prompt(child)
            return ['PORTSEC_COMMAND_ERROR: configuration query incomplete']
    return safe_run(child, command, timeout=timeout)


def collect_extended(child, vendor, started):
    ports, failures, timings = collect(child, vendor)
    command = {'cisco':'show running-config', 'huawei':'display current-configuration', 'extreme':'show configuration'}[vendor]
    remaining = 110 - (time.monotonic() - started)
    lines = []
    if remaining >= 9 and ports and isinstance(getattr(child, "after", ""), str):
        t = time.monotonic()
        lines = read_config_snapshot(child, vendor, command, timeout=min(25, remaining - 7))
        timings[command] = int((time.monotonic() - t) * 1000)
    ports, status = enrich_config_macs(ports, vendor, lines)
    # An unsuccessful FDB query cannot support an empty-port inference.
    fdb_commands = {'cisco': {'show mac address-table', 'show mac-address-table'}, 'huawei': {'display mac-address'}, 'extreme': {'show fdb'}}[vendor]
    if any(c in fdb_commands for c in failures):
        for p in ports:
            if not p['macs']: p['config_mac_coverage'] = 'unknown'
    if status == 'unavailable':
        failures.append(command if lines else command + ' (not completed)')
    return ports, failures, timings, status


def save_result(path, data):
    if path == "-":
        json.dump(data, sys.stdout, ensure_ascii=False, separators=(",", ":"))
        sys.stdout.write("\n")
        return
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def security_session(child, vendor, protected, target=None, clock=time.monotonic):
    """Read port status, MAC evidence and protection in ONE live SSH session.

    The scanner is a pure consumer of the existing command transport. No cache,
    subprocess, config mode, retries of writes, or second login. Cisco FDB is
    supplementary positive evidence; absence in parsed FDB is not proof of zero.
    """
    import set_sticky_scan as scanner
    journal = []
    status_keys = None
    deadline = clock() + 65

    def run(command, timeout):
        nonlocal status_keys
        if not command.startswith(("show ", "display ")) and command not in (
            "terminal length 0", "screen-length 0 temporary", "disable clipaging"
        ):
            raise ValueError("Read-only operation")
        if any(c in command for c in (";", "\n", "\r", "|", "`")):
            raise ValueError("Invalid command")
        if clock() >= deadline:
            raise TimeoutError("Read budget exceeded")
        try:
            lines = run_command(child, command, timeout=max(1, min(timeout, deadline-clock())))
        except Exception:
            journal.append({"command": command, "status": "timeout/transport"})
            raise RuntimeError("CLI transport interrupted")
        rejected = bool(scanner.ERROR.search("\n".join(lines)) or scanner.MORE_ERROR.search("\n".join(lines)) or command_error(lines))
        status = "rejected" if rejected else ("empty" if command.startswith(("show ", "display ")) and not any(x.strip() for x in lines) else "ok")
        journal.append({"command": command, "status": status})
        if rejected:
            return ["PORTSEC_COMMAND_ERROR: rejected"]
        if command == "show interfaces status" and status == "ok" and status_keys is None:
            status_keys = {scanner.key(p) for p,s,v,d in scanner.status_rows(lines)}
        return lines

    def invalidate(result, reason):
        result["complete"] = False
        result["reason"] = reason
        result["ready"] = []
        for port in result["ports"]:
            if port["decision"] in ("ready", "candidate"):
                port.update(decision="unverified", reason=reason)
        result["counts"].update(ready=0,
            excluded=sum(x["decision"] == "excluded" for x in result["ports"]),
            unverified=sum(x["decision"] == "unverified" for x in result["ports"]))

    try:
        if vendor == "cisco":
            run("show version", 8)
            result = scanner.scan(run, protected, deadline, clock=clock, target=target)
            if result["complete"] and result["ready"]:
                # Additional positive evidence from the existing MAC-table parser.
                # Run it after the configuration scan, then recheck link/VLAN.
                lines = run("show mac address-table", 12)
                if journal[-1]["status"] != "ok":
                    lines = run("show mac-address-table", 10)
                if journal[-1]["status"] != "ok":
                    invalidate(result, "Таблица MAC не подтверждена")
                else:
                    mac_ports = {}
                    parse_cisco_macs(lines, mac_ports)
                    # Require known header or recognized records. Unknown layout
                    # must not be interpreted as an empty FDB.
                    text = "\n".join(lines)
                    header = re.search(r"(?im)^\s*(?:vlan\s+mac\s+address|mac\s+address\s+table|destination\s+address\s+address\s+type)", text)
                    if not header and not mac_ports:
                        invalidate(result, "Формат таблицы MAC не подтверждён")
                    else:
                        observed = {scanner.key(k): v["macs"] for k,v in mac_ports.items()}
                        for port in result["ports"]:
                            macs = observed.get(scanner.key(port["port"]), [])
                            port["fdb_observed"] = len({x["mac"] for x in macs}) if macs else None
                            if macs and port["decision"] == "ready":
                                port.update(decision="excluded", reason="Обнаружены MAC в живой FDB")
                                result["skipped"].append({"port":port["port"],"reason":port["reason"]})
                        status = run("show interfaces status", 8)
                        if journal[-1]["status"] != "ok":
                            invalidate(result, "Контрольное состояние порта не подтверждено")
                        else:
                            latest = {scanner.key(p): (s,v,d) for p,s,v,d in scanner.status_rows(status)}
                            if set(latest) != status_keys:
                                invalidate(result, "Состав таблицы портов изменился после проверки MAC")
                            for port in result["ports"]:
                                if port["decision"] != "ready": continue
                                state = latest.get(scanner.key(port["port"]))
                                if not state or state[:2] != ("notconnect", port["vlan"]) or scanner.RESERVED.search(state[2]):
                                    port.update(decision="excluded", reason="Состояние изменилось после проверки MAC")
                                    result["skipped"].append({"port":port["port"],"reason":port["reason"]})
                            result["ready"] = [{"port":p["port"],"vlan":p["vlan"]} for p in result["ports"] if p["decision"] == "ready"]
                            result["counts"].update(ready=len(result["ready"]),excluded=sum(p["decision"]=="excluded" for p in result["ports"]))
        else:
            result = scanner.research_scan(vendor, run, protected, deadline, clock=clock, target=target)
        result.update(commands=journal, vendor=vendor, engine="switch_map_cli", read_only=True)
        return result
    except Exception:
        # Never expose CLI output or credentials on failure.
        return {"ok":False,"complete":False,"ready":[],"reason":"Ошибка чтения или формата CLI","commands":journal,"vendor":vendor,"engine":"switch_map_cli","read_only":True}


def security_main(argv):
    """Unified engine entry point; old SET STICKY CLI delegates here."""
    import ipaddress
    import set_sticky_scan as scanner
    p = argparse.ArgumentParser()
    p.add_argument("--security-check", action="store_true", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--protected", required=True)
    p.add_argument("--vendor", choices=("cisco", "extreme", "huawei"), default="cisco")
    p.add_argument("--port")
    a = p.parse_args(argv)
    child = None
    stage = "INPUT"
    try:
        ipaddress.IPv4Address(a.host)
        if not re.fullmatch(r"[A-Za-z0-9_.@\\-]{1,128}", a.user) or a.user.startswith("-"):
            raise ValueError("Invalid user")
        if a.port is not None and not {"cisco":scanner.PORT,"extreme":scanner.EX_PORT,"huawei":scanner.HW_PORT}[a.vendor].fullmatch(a.port):
            raise ValueError("Invalid port")
        raw = json.loads(a.protected)
        if not isinstance(raw,list) or any(not isinstance(x,str) for x in raw):
            raise ValueError("Invalid protected ports")
        protected = {scanner.vendor_key(a.vendor,x) for x in raw}
        password = sys.stdin.readline().rstrip("\r\n")
        if not password: raise ValueError("No password")
        stage = "SSH"
        child = connect(a.host,a.user,password,a.vendor)
        password = None
        stage = "CLI"
        result = security_session(child,a.vendor,protected,a.port)
        ok = result.get("ok",True)
        print(json.dumps({**result,"ok":ok},ensure_ascii=False))
        return 0 if ok else 1
    except Exception:
        print(json.dumps({"ok":False,"complete":False,"ready":[],"reason":{"INPUT":"Некорректные входные параметры","SSH":"SSH-сессия не установлена","CLI":"Ошибка чтения или формата CLI"}[stage],"commands":[],"engine":"switch_map_cli","read_only":True},ensure_ascii=False))
        return 1
    finally:
        if child is not None:
            try: child.close(force=True)
            except Exception: pass


# ACTIONS-140 r2: narrow Cisco pilot. All other profiles are command previews.
# ACTIONS-140 R2 / verified Cisco CLI profile. Ordinary collector unchanged.
_STICKY_REJECT = re.compile(r'(?im)^\s*(?:%\s*)?(?:invalid input|incomplete command|ambiguous command|unknown command|unrecognized command|error:|wrong parameter|too many parameters|command authorization failed|authorization failed|permission denied|access denied|not authorized|insufficient privilege|failed\b|denied\b)|^\s*\^\s*$|--\s*more\s*--|PORTSEC_COMMAND_ERROR')


def sticky_config(lines):
    if not lines or lines[-1].strip()!='end' or _STICKY_REJECT.search('\n'.join(lines)):
        raise ValueError('Configuration not complete')
    start=next((i for i,x in enumerate(lines) if re.fullmatch(r'version \S+',x.strip())),None)
    if start is None or not any(x.strip().startswith('hostname ') for x in lines[start:]):
        raise ValueError('Configuration header not confirmed')
    if any(not re.fullmatch(r'(?:Building configuration\.\.\.|Current configuration : \d+ bytes|Using \d+ out of \d+ bytes|!.*)',x.strip()) for x in lines[:start]):
        raise ValueError('Unknown configuration header')
    return tuple(x.rstrip() for x in lines[start:] if x.strip())


def sticky_digest(config):
    import hashlib
    return hashlib.sha256('\n'.join(config).encode()).hexdigest()


def sticky_port_body(config, port):
    from set_sticky_scan import key
    blocks=[]; cur=None
    for line in config:
        if line.startswith('interface '):
            cur=[] if key(line.split(maxsplit=1)[1])==key(port) else None
            if cur is not None:blocks.append(cur)
        elif line.startswith((' ','\t')):
            if cur is not None:cur.append(line.strip())
        else:cur=None
    if len(blocks)!=1:raise ValueError('Target configuration block not unique')
    return tuple(blocks[0])


def sticky_mac_list(value):
    if not isinstance(value,str):raise ValueError('MAC list invalid')
    items=value.split(',')
    if not 1<=len(items)<=2 or len(set(items))!=len(items) or any(not re.fullmatch(r'(?:02[0-9a-f]{2}|1211)\.[0-9a-f]{4}\.[0-9a-f]{4}',m) for m in items):raise ValueError('MAC list invalid')
    return items


def sticky_without(config, port, mac):
    body=sticky_port_body(config,port)
    access=[x.split()[-1] for x in body if re.fullmatch(r'switchport access vlan \d+',x)]
    voice=[x.split()[-1] for x in body if re.fullmatch(r'switchport voice vlan \d+',x)]
    if len(access)>1 or len(voice)>1 or voice and voice[0]==(access[0] if access else '1'):raise ValueError('Ambiguous VLAN')
    items=sticky_mac_list(mac)
    allowed={}
    for i,m in enumerate(items):
        command='switchport port-security mac-address sticky '+m
        allowed[m]={command+' vlan voice',command+' vlan '+voice[0]} if i==1 and voice else {command,command+' vlan access',command+' vlan '+(access[0] if access else '1')}
    cur=None;out=[];found={m:0 for m in items}
    for line in config:
        if line.startswith('interface '):cur=canonical_port(line.split(maxsplit=1)[1]).lower()
        elif not line.startswith((' ','\t')):cur=None
        matches=[m for m in items if cur==canonical_port(port).lower() and line.strip() in allowed[m]]
        if matches:found[matches[0]]+=1;continue
        out.append(line)
    if any(n!=1 for n in found.values()):raise ValueError('Exact sticky delta not confirmed')
    return tuple(out)


def sticky_existing(cfg, access, voice):
    """Recognize only individual sticky addresses; never remove learning or static MACs."""
    rows=[]
    prefix='switchport port-security mac-address '
    for raw in cfg:
        line=raw.strip().lower()
        if not line.startswith(prefix) or line==prefix+'sticky':continue
        m=re.fullmatch(r'switchport port-security mac-address sticky ([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})(?: vlan (access|voice|[0-9]{1,4}))?',line)
        if not m:raise ValueError('Non-sticky or unknown secure MAC')
        mac,v=m.groups();role='access' if v in (None,'access',str(access)) else 'voice' if voice is not None and v in ('voice',str(voice)) else None
        if role is None or int(mac[:2],16)&1 or mac=='0000.0000.0000':raise ValueError('Unknown sticky VLAN or address')
        rows.append((raw.strip(),mac,role))
    if len({r[1] for r in rows})!=len(rows):raise ValueError('Duplicate sticky address')
    return tuple(rows)


def sticky_remove_old(config, port, rows):
    commands={x[0] for x in rows};cur=None;found=[];out=[]
    for line in config:
        if line.startswith('interface '):cur=canonical_port(line.split(maxsplit=1)[1]).lower()
        elif not line.startswith((' ','\t')):cur=None
        if cur==canonical_port(port).lower() and line.strip() in commands:found.append(line.strip());continue
        out.append(line)
    if sorted(found)!=sorted(commands):raise ValueError('Old sticky configuration not confirmed')
    return tuple(out)


def sticky_port_policy(port,cfg,sec,mode,vlan):
    import set_sticky_scan as scanner
    c=[x.strip().lower() for x in cfg if x.strip()]
    def vid(x):return int(x) if re.fullmatch(r'[0-9]{1,4}',str(x)) and 1<=int(x)<=4094 else None
    def live(name):
        m=re.fullmatch(r'([0-9]{1,4})(?:\s+\([^\r\n]*\))?',scanner.field(mode,name))
        return vid(m[1]) if m else None
    def configured(prefix,default=None):
        rows=[x for x in c if x.startswith(prefix)]
        return default if not rows else vid(rows[0][len(prefix):]) if len(rows)==1 else None
    access=configured('switchport access vlan ',1)
    voice_lines=[x for x in c if x.startswith('switchport voice vlan')]
    voice=configured('switchport voice vlan ')
    if access is None or access!=vid(vlan) or access!=live('Access Mode VLAN'):raise ValueError('Data VLAN not confirmed')
    if voice_lines:
        if len(voice_lines)!=1 or voice is None or voice==access or voice!=live('Voice VLAN'):raise ValueError('Voice VLAN not confirmed')
    elif scanner.field(mode,'Voice VLAN') not in ('none','disabled'):raise ValueError('Voice VLAN not confirmed')
    maximum=scanner.field(sec,'Maximum MAC Addresses')
    total=int(maximum) if re.fullmatch(r'[1-9][0-9]{0,4}',maximum) else 0
    limits={}
    for line in c:
        if not line.startswith('switchport port-security maximum'):continue
        m=re.fullmatch(r'switchport port-security maximum ([1-9][0-9]{0,4})(?: vlan (access|voice))?',line)
        if not m or (m[2] or 'total') in limits:raise ValueError('Unknown security limit')
        limits[m[2] or 'total']=int(m[1])
    if total not in (1,2) or limits.get('total',1)!=total or not 1<=limits.get('access',total)<=total:
        raise ValueError('Data slot not confirmed')
    if 'voice' in limits and (not voice_lines or not 1<=limits['voice']<=total):raise ValueError('Voice slot not confirmed')
    # Only the confirmed 1/2-slot policy; validate all old entries and counters.
    roles=('access','voice') if total==2 and voice_lines else ('access',)*total
    if roles.count('access')>limits.get('access',total) or roles.count('voice')>limits.get('voice',total):raise ValueError('VLAN slot count not confirmed')
    old=sticky_existing(cfg,access,voice)
    if len(old)>total or any(sum(x[2]==role for x in old)>limits.get(role,total) for role in ('access','voice')):raise ValueError('Old slot allocation not confirmed')
    for name,expected in [('Total MAC Addresses',len(old)),('Configured MAC Addresses',0),('Sticky MAC Addresses',len(old))]:
        if scanner.field(sec,name)!=str(expected):raise ValueError('Secure MAC counters do not match sticky configuration')
    cfg2=[x for x in cfg if not x.strip().lower().startswith('switchport voice vlan') and x.strip() not in {r[0] for r in old}]
    sec2=[re.sub(r'(?i)^(\s*(?:Total|Configured|Sticky) MAC Addresses\s*:\s*)[0-9]+\s*$',r'\g<1>0',re.sub(r'(?i)^(\s*Maximum MAC Addresses\s*:\s*)[0-9]+\s*$',r'\g<1>1',x)) for x in sec]
    if scanner.check(port,cfg2,sec2,mode):raise ValueError('Port security not ready')
    return access,voice,total,roles,old


def sticky_lldp_ports(lines):
    import set_sticky_scan as scanner
    text='\n'.join(lines)
    totals=re.findall(r'(?im)^\s*Total entries displayed\s*:\s*(\d+)\s*$',text)
    if len(totals)!=1 or not re.search(r'(?im)^\s*Device ID\s+Local Intf\b',text):raise ValueError('Neighbor data not complete')
    ports=[]
    for line in lines:
        matches=re.findall(r'(?i)(?:^|\s)((?:Fa|Gi|Te|Eth|FastEthernet|GigabitEthernet|TenGigabitEthernet|Ethernet)\s*\d+(?:/\d+){0,2})\s+\d+\s+',line)
        if len(matches)>1:raise ValueError('Ambiguous neighbor row')
        if matches:ports.append(scanner.key(matches[0].replace(' ','')))
    if len(ports)!=int(totals[0]):raise ValueError('Neighbor data not complete')
    return ports


def sticky_fdb_rows(lines):
    text='\n'.join(lines)
    if not re.search(r'(?im)^\s*(?:vlan\s+mac\s+address|mac\s+address\s+table|mac\s+address\s+type)',text):raise ValueError('FDB format unknown')
    rows=[]
    for line in lines:
        if not MAC_DOT.search(line):continue
        m=re.fullmatch(r'\s*(\S+)\s+([0-9a-f.]{14})\s+(\S+)\s+(\S+)\s*',line,re.I)
        n=re.fullmatch(r'\s*([0-9a-f.]{14})\s+(\S+)\s+(\S+)\s+(\S+)\s*',line,re.I)
        if m:vlan,mac,typ,port=m.groups()
        elif n:mac,typ,vlan,port=n.groups()
        else:raise ValueError('FDB row unknown')
        if not MAC_DOT.fullmatch(mac):raise ValueError('FDB MAC unknown')
        rows.append((mac.lower(),port))
    totals=re.findall(r'(?im)^\s*Total Mac Addresses for this criterion\s*:\s*(\d+)\s*$',text)
    if len(totals)!=1 or int(totals[0])!=len(rows):raise ValueError('FDB data not complete')
    return rows


def sticky_cisco_session(child, action, port, protected, mac=None, expected=None, dry_run=False, expected_startup=None, allow_existing=False, replace_macs=(), before_digest=None):
    import set_sticky_scan as scanner
    import secrets
    journal=[]; changed=False; stage='privilege'
    base=str(getattr(child,'after','')).strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]+#',base):
        return {'ok':False,'reason':'Privileged IOS prompt not confirmed','commands':[]}
    hostname=base[:-1]; prompt=base
    def run(command, next_prompt=None, read=True):
        nonlocal prompt,stage
        stage=command
        child.sendline(command)
        child.expect(r'(?m)^'+re.escape(next_prompt or prompt)+r'[ \t]*\r?$',timeout=15)
        lines=[x.rstrip() for x in (child.before or '').replace('\r','').split('\n') if x.strip() and x.strip()!=command]
        prompt=next_prompt or prompt
        if _STICKY_REJECT.search('\n'.join(lines)) or (not command.startswith(('show running-config','show startup-config')) and (scanner.ERROR.search('\n'.join(lines)) or scanner.MORE_ERROR.search('\n'.join(lines)) or command_error(lines))) or (not command.startswith('show ') and re.search(r'(?i)failed|denied|not authorized|% ?error','\n'.join(lines))):
            raise ValueError('CLI rejected command')
        if read and not lines:raise ValueError('Empty CLI response')
        journal.append(command);return lines
    try:
        if not scanner.PORT.fullmatch(port) or scanner.key(port) in protected:raise ValueError('Port excluded')
        if action not in ('write','save','save-current') or dry_run and action!='write':raise ValueError('Invalid action')
        run('terminal length 0',read=False)
        if action in ('save','save-current'):
            before=sticky_config(run('show running-config'))
        if action=='save-current':
            stage='save current configuration'
            changed=True
            run('write memory',read=False)
            if sticky_config(run('show startup-config'))!=before or sticky_config(run('show running-config'))!=before:raise ValueError('Save not confirmed')
            return {'ok':True,'saved':True,'commands':journal,'mac':''}
        if action=='save':
            startup=sticky_config(run('show startup-config'))
            stage='save configuration comparison'
            if not expected or sticky_digest(before)!=expected:raise ValueError('Running config changed since write')
            baseline=sticky_without(before,port,mac)
            original_digest=before_digest or sticky_digest(baseline)
            if expected_startup is not None and sticky_digest(startup)!=expected_startup:raise ValueError('Startup config changed since write')
            if original_digest!=sticky_digest(startup) and (not allow_existing or expected_startup is None):raise ValueError('Unrelated configuration changes require explicit full-save approval')
            if sticky_config(run('show running-config'))!=before or sticky_config(run('show startup-config'))!=startup:raise ValueError('Configuration changed during save validation')
            changed=True
            run('write memory',read=False)
            if sticky_config(run('show startup-config'))!=before or sticky_config(run('show running-config'))!=before:raise ValueError('Save not confirmed')
            return {'ok':True,'saved':True,'commands':journal,'mac':mac}
        def preflight(reuse_cfg=None):
            nonlocal stage
            status=scanner.status_rows(run('show interfaces status'))
            match=[r for r in status if scanner.key(r[0])==scanner.key(port)]
            if len(match)!=1 or match[0][1]!='notconnect' or not match[0][2].isdigit() or scanner.RESERVED.search(match[0][3]):raise ValueError('Port not physically disconnected access')
            actual=match[0][0]
            cfg=run('show running-config interface '+actual) if reuse_cfg is None else ['interface '+actual,*(' '+line for line in sticky_port_body(reuse_cfg,actual)),'end']
            sec=run('show port-security interface '+actual)
            mode=run('show interfaces '+actual+' switchport')
            stage='port policy'; policy=sticky_port_policy(actual,cfg,sec,mode,match[0][2])
            if scanner.key(actual) in sticky_lldp_ports(run('show lldp neighbors')):raise ValueError('Neighbor present')
            fdb=sticky_fdb_rows(run('show mac address-table'))
            old_macs={r[1] for r in policy[4]}
            if any(scanner.key(x)==scanner.key(actual) and m not in old_macs for m,p in fdb for x in p.split(',')):raise ValueError('Unknown FDB MAC found')
            if not dry_run and replace_macs is not None and set(replace_macs)!=old_macs:raise ValueError('Existing sticky MACs differ from approved selection')
            return actual,match,policy,fdb,sticky_port_body(cfg,actual)
        actual,match,policy,fdb,body=preflight()
        # Read full configurations once, immediately after the live port preflight.
        # The exact target body must agree, then final live status/counters/LLDP/FDB
        # are rechecked before mutation; the full delta is validated afterwards.
        before=sticky_config(run('show running-config'));startup=sticky_config(run('show startup-config'))
        if sticky_port_body(before,actual)!=body:raise ValueError('Interface configuration changed')
        stage='global static MAC check'
        for line in before:
            if re.match(r'(?i)^mac[- ]address-table static ',line.strip()):
                static=re.fullmatch(r'(?i)mac[- ]address-table static '+CONFIG_MAC+r' vlan \d+ (?:interface (.+)|drop)',line.strip())
                if not static:raise ValueError('Global static MAC format unknown')
                if static[1]:
                    destinations=re.split(r'[ ,]+',static[1])
                    if not all(scanner.PORT.fullmatch(x) or re.fullmatch(r'(?i)(?:Po|Port-channel)\d+',x) for x in destinations):raise ValueError('Global static MAC destination unknown')
                    if scanner.key(actual) in [scanner.key(x) for x in destinations]:raise ValueError('Global static MAC found')
        # Check device-wide configured/FDB addresses and the new batch against one another.
        existing={re.sub(r'[^0-9a-f]','',x.lower()) for x in re.findall(CONFIG_MAC,'\n'.join(before+startup),re.I)}
        existing.update(x.replace('.','') for x,_ in fdb)
        entries=[]
        for role in policy[3]:
            for _ in range(20):
                compact='1211'+secrets.token_hex(4)
                if compact not in existing:break
            else:raise ValueError('MAC collision')
            existing.add(compact)
            entries.append({'mac':'.'.join(compact[i:i+4] for i in (0,4,8)),'vlan':policy[0] if role=='access' else policy[1],'role':role})
        mac=','.join(e['mac'] for e in entries)
        actual2,match2,policy2,fdb2,_=preflight(before)
        stage='final port check'
        if (actual2,match2,policy2)!=(actual,match,policy) or any(m in sticky_mac_list(mac) for m,_ in fdb2):raise ValueError('Final port check failed')
        if dry_run:return {'ok':True,'dry_run':True,'save_blocked':before!=startup,'data_vlan':policy[0],'voice_vlan':policy[1],'maximum':policy[2],'roles':list(policy[3]),'existing_count':len(policy[4]),'commands':journal}
        plan=scanner.sticky_plan('cisco',actual,match[0][2],'02ff.ffff.ffff') # navigation only; actual MACs below
        run(plan['write'][0],hostname+'(config)#',False)
        run(plan['write'][1],hostname+'(config-if)#',False)
        for command,_,_ in policy[4]:
            changed=True
            run('no '+command,read=False)
        for entry in entries:
            command='switchport port-security mac-address sticky '+entry['mac']
            if policy[1] is not None:command+=' vlan '+entry['role']
            changed=True
            run(command,read=False)
        run('end',base,False)
        after=sticky_config(run('show running-config'))
        stage='exact delta check'
        if sticky_without(after,actual,mac)!=sticky_remove_old(before,actual,policy[4]):raise ValueError('Unexpected configuration delta')
        stage='post-write counters'
        final_sec=run('show port-security interface '+actual)
        if any(scanner.field(final_sec,k)!=str(v) for k,v in [('Port Security','enabled'),('Port Status','secure-down'),('Maximum MAC Addresses',policy[2]),('Total MAC Addresses',len(entries)),('Configured MAC Addresses',0),('Sticky MAC Addresses',len(entries))]):raise ValueError('Written MAC count not confirmed')
        if sticky_config(run('show startup-config'))!=startup:raise ValueError('Startup changed')
        return {'ok':True,'written':True,'saved':False,'mac':mac,'macs':entries,'digest':sticky_digest(after),'startup_digest':sticky_digest(startup),'before_digest':sticky_digest(before),'commands':journal,'save_blocked':before!=startup}
    except Exception as exc:
        safe_detail = str(exc) if isinstance(exc,ValueError) and str(exc) in {'Old slot allocation not confirmed','Secure MAC counters do not match sticky configuration','Non-sticky or unknown secure MAC','Unknown sticky VLAN or address','Existing sticky MACs differ from approved selection','Unknown FDB MAC found','Unexpected configuration delta','Written MAC count not confirmed','CLI rejected command','Running config changed since write','Startup config changed since write','Unrelated configuration changes require explicit full-save approval'} else ''
        return {'ok':False,'uncertain':changed,'reason':('Изменение не подтверждено — проверьте конфигурацию вручную' if changed else 'Предварительная проверка не пройдена; запись не выполнялась')+' ['+stage+']'+(' — '+safe_detail if safe_detail else ''),'commands':journal}


# ATLAS EXTREME: EXOS 16.2 FDB/lock-learning, not Cisco Sticky.
_EX_NAME = r'[A-Za-z0-9_.-]{1,64}'
_EX_PORT = r'\d{1,4}(?::\d{1,4})?'
_EX_MAC = r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}'


def exos_security_row(lines, port):
    text='\n'.join(lines)
    if not re.search(r'(?im)^\s*Port\s+Limit\s+State\s+Learned\s+Blackholed\s+Locked\b',text):
        raise ValueError('EXOS security table header missing')
    rows=[x.split() for x in lines if x.split() and x.split()[0]==port]
    if len(rows)!=1 or len(rows[0])!=6:
        raise ValueError('EXOS port security row missing or ambiguous')
    _,limit,state,learned,blackholed,locked=rows[0]
    if not (limit.lower()=='unlimited' or limit.isdigit()) or state.lower() not in ('locked','unlocked') or not all(x.isdigit() for x in (learned,blackholed,locked)):
        raise ValueError('EXOS security fields unknown')
    return (None if limit.lower()=='unlimited' else int(limit),state.lower(),int(learned),int(blackholed),int(locked))


def exos_fdb_target(lines, port):
    text='\n'.join(lines)
    if not re.search(r'(?im)^\s*Mac\s+Vlan\s+Age\s+Flags\s+Port',text) or not re.search(r'(?im)^\s*Total:',text):
        raise ValueError('EXOS FDB table incomplete')
    rows=[]
    for line in lines:
        parts=line.split()
        if not parts or not re.fullmatch(_EX_MAC,parts[0]):continue
        if len(parts)<5:raise ValueError('EXOS FDB row incomplete')
        v=re.fullmatch('('+_EX_NAME+r')\((\d+)\)',parts[1])
        if not v or not re.fullmatch(r'\d+',parts[2]):raise ValueError('EXOS FDB VLAN/age unknown')
        # Port-filtered output must contain only exact single-port rows.
        if parts[-1]!=port:raise ValueError('EXOS FDB destination ambiguous')
        flags=''.join(parts[3:-1])
        if not flags or not set(flags)<=set('spmil'):raise ValueError('EXOS non-permanent or special FDB entry')
        if not ('s' in flags and 'p' in flags and 'm' in flags):raise ValueError('EXOS FDB not permanent static')
        rows.append((parts[0].lower(),v[1],int(v[2]),flags))
    if len({(x[0],x[1]) for x in rows})!=len(rows):raise ValueError('EXOS duplicate FDB row')
    return rows


def exos_memberships(config, port):
    from set_sticky_scan import expand_spec, RESERVED
    tags={};membership={};config_macs=set()
    for raw in config:
        s=raw.strip()
        m=re.fullmatch(r'(?i)configure vlan "?('+_EX_NAME+r')"? tag (\d+)',s)
        if m:tags[m[1]]=int(m[2]);continue
        m=re.match(r'(?i)^configure vlan "?('+_EX_NAME+r')"? add ports? (\S+)(?:\s+(tagged|untagged))?\s*$',s)
        if m:
            members=expand_spec(m[2])
            if members is None:raise ValueError('EXOS membership range unknown')
            if port in members:
                if m[1] in membership:raise ValueError('EXOS duplicate VLAN membership')
                membership[m[1]]=(m[3] or 'untagged').lower()
            continue
        if re.match(r'(?i)^configure vlan .* add ports?\b',s):raise ValueError('EXOS special VLAN membership unsupported')
        m=re.match(r'(?i)^enable sharing (\S+) grouping (\S+)',s)
        if m:
            members=expand_spec(m[2]);
            if members is None or port==m[1] or port in members:raise ValueError('EXOS LAG or unknown group')
        m=re.match(r'(?i)^configure ports? (\S+) (?:description-string|display-string) (.*)',s)
        if m:
            members=expand_spec(m[1]);
            if members is None or port in members and RESERVED.search(m[2]):raise ValueError('EXOS protected port description')
        # Other MAC-locking/stack/MLAG/EAPS/PVLAN policies are not interchangeable.
        if re.match(r'(?i)^(?:enable|configure) (?:mac-locking|mac-lockdown-timeout|mlag|eaps|pvlan|private-vlan)\b',s):
            # Global active topology/security features need a separate profile.
            raise ValueError('EXOS special security/topology profile unsupported')
        m=re.fullmatch(r'(?i)create (?:fdb|fdbentry) ('+_EX_MAC+r') vlan "?('+_EX_NAME+r')"? ports? (\S+)',s)
        if m:
            members=expand_spec(m[3]);
            if members is None:raise ValueError('EXOS configured FDB range unknown')
            if port in members:
                if members!={port}:raise ValueError('EXOS shared static FDB')
                config_macs.add((m[1].lower(),m[2]))
        elif re.match(r'(?i)^create (?:fdb|fdbentry)\b',s) and not re.search(r'(?i)\bblackhole\s*$',s):
            raise ValueError('EXOS special static FDB format unsupported')
    if not (1<=len(membership)<=2) or list(membership.values()).count('untagged')!=1 or list(membership.values()).count('tagged')>1:
        raise ValueError('EXOS requires one Data and optional one Voice VLAN')
    if any(n not in tags or not 1<=tags[n]<=4094 for n in membership) or len({tags[n] for n in membership})!=len(membership):
        raise ValueError('EXOS VLAN IDs not confirmed')
    return {n:(tags[n],t) for n,t in membership.items()},config_macs


def exos_port_down(lines,port):
    text='\n'.join(lines)
    if not re.search(r'(?im)^\s*Port:\s*'+re.escape(port)+r'\s*$',text) or not re.search(r'(?im)^\s*Link State:\s*Ready\s*$',text) or not re.search(r'(?im)^\s*Admin state:\s*(?:Enabled|Disabled)\b',text):
        raise ValueError('EXOS port not confirmed DOWN')
    if not re.search(r'(?im)^\s*Trunking:\s*Load sharing is not enabled\.',text) or not re.search(r'(?im)^\s*NetLogin:\s*Disabled\s*$',text):
        raise ValueError('EXOS trunk or NetLogin state unknown')


def exos_save(child):
    child.sendline('save')
    confirm=r'(?i)(?:do you want to save configuration[^\r\n]*\(y\s*(?:or|/)\s*n\)|overwrite it\?\s*\(y/N\))\s*\??\s*$'
    success=r'(?i)configuration saved[^\r\n]*successfully'
    confirmed=False;done=False;transcript=''
    for _ in range(8):
        i=child.expect([confirm,success,PROMPT,pexpect.EOF,pexpect.TIMEOUT],timeout=90)
        transcript+=str(child.before or '')
        if re.search(r'(?im)^\s*(?:error:|failed|permission denied|invalid input)',transcript):raise ValueError('EXOS save rejected')
        if i==0 and not confirmed:
            child.sendline('y');confirmed=True
        elif i==1:done=True
        elif i==2 and done:return
        else:raise ValueError('EXOS save not explicitly confirmed')
    raise ValueError('EXOS save confirmation incomplete')


def sticky_extreme_session(child,action,port,protected):
    import secrets
    from set_sticky_scan import ERROR, MORE_ERROR
    journal=[];changed=False;stage='preflight'
    def run(command,read=True):
        nonlocal changed
        if not read:changed=True
        journal.append(command)
        lines=run_command(child,command,timeout=35)
        text='\n'.join(lines)
        if command_error(lines) or ERROR.search(text) or MORE_ERROR.search(text) or re.search(r'(?im)^\s*(?:error:|invalid|failed|failure|cannot|unable|permission denied|warning:)',text):raise ValueError('EXOS rejected '+command.split()[0])
        if command.startswith('show ') and not text.strip():raise ValueError('EXOS empty read')
        return lines
    def snapshot():
        return exos_fdb_target(run('show fdb ports '+port),port)
    def security(n):return exos_security_row(run('show vlan '+n+' security'),port)
    try:
        if port in protected or not re.fullmatch(_EX_PORT,port):raise ValueError('EXOS protected/invalid port')
        run('disable clipaging')
        ver='\n'.join(run('show version'))
        if not re.search(r'(?i)ExtremeXOS\s+version\s+16\.2(?:\.|\b)',ver):raise ValueError('EXOS version outside verified 16.2 profile')
        if action=='save-current':
            stage='save';changed=True;journal.append('save');exos_save(child)
            return {'ok':True,'saved':True,'commands':journal}
        if action!='write':raise ValueError('EXOS operation unsupported')
        exos_port_down(run('show ports '+port+' information detail'),port)
        cfg=run('show configuration')
        vlans,configured=exos_memberships(cfg,port)
        live={};parse_extreme_vlan(run('show vlan detail'),live);finalize_extreme_vlans(live)
        expected={str(v)+' ('+t+')' for v,t in vlans.values()}
        if set(live.get(port,{}).get('vlans',[]))!=expected:raise ValueError('EXOS live/configured VLAN mismatch')
        lldp=run('show lldp neighbors detailed')
        if any(x.get('local_port')==port for x in parse_extreme_lldp(lldp)):raise ValueError('EXOS LLDP neighbor present')
        old=snapshot();policies={n:security(n) for n in vlans}
        if any(n not in vlans or v!=vlans[n][0] or ('l' not in flags and not mac.startswith('12:11:')) for mac,n,v,flags in old):raise ValueError('EXOS unrelated static MAC or VLAN')
        if not configured<={(mac,n) for mac,n,v,flags in old}:raise ValueError('EXOS configured FDB missing in live table')
        plans=[]
        for n,(v,role) in vlans.items():
            limit,state,learned,blackholed,locked=policies[n]
            rows=[x for x in old if x[1]==n]
            if learned or blackholed or locked!=sum('l' in x[3] for x in rows):raise ValueError('EXOS learning/blackhole counters not compatible')
            # EXOS locked limit 0 is NOT a capacity; preserve observed count,
            # or default to two Data / one Voice when no positive limit exists.
            fallback=2 if role=='untagged' else 1
            count=limit if limit is not None and limit>0 else (len(rows) if state=='locked' and rows else max(fallback,len(rows)))
            if not 1<=count<=32 or len(rows)>32:raise ValueError('EXOS unsupported MAC capacity')
            plans.append((n,v,role,count,state))
        global_fdb=run('show fdb')
        if not any(re.match(r'(?i)^\s*Total:',x) for x in global_fdb):raise ValueError('EXOS global FDB incomplete')
        for mac,n,v,flags in old:
            found=[]
            for line in global_fdb:
                fields=line.split()
                if len(fields)>=2 and fields[0].lower()==mac and fields[1]==n+'('+str(v).zfill(4)+')':found.append(fields)
                elif len(fields)>=2 and fields[0].lower()==mac and re.fullmatch(re.escape(n)+r'\(0*'+str(v)+r'\)',fields[1]):found.append(fields)
            if len(found)!=1 or found[0][-1]!=port:raise ValueError('EXOS old FDB is not unique on target VLAN')
        used={x.lower() for x in re.findall(_EX_MAC,'\n'.join(global_fdb+cfg))}
        new=[]
        for n,v,role,count,state in plans:
            for _ in range(count):
                for attempt in range(30):
                    c='1211'+secrets.token_hex(4);mac=':'.join(c[i:i+2] for i in range(0,12,2))
                    if mac not in used:break
                else:raise ValueError('EXOS MAC collision')
                used.add(mac);new.append((mac,n,v,role))
        exos_port_down(run('show ports '+port+' information detail'),port)
        if snapshot()!=old:raise ValueError('EXOS target FDB changed')
        # Add and verify first; old authorization remains until new entries exist.
        stage='add new FDB'
        for mac,n,v,role in new:run('create fdb '+mac+' vlan '+n+' ports '+port,False)
        new_keys={(mac,n,v) for mac,n,v,role in new};old_keys={(mac,n,v) for mac,n,v,flags in old}
        if {(m,n,v) for m,n,v,f in snapshot()}!=new_keys|old_keys:raise ValueError('EXOS new FDB not fully confirmed')
        stage='lock learning'
        for n,v,role,count,state in plans:
            if state!='locked':run('configure ports '+port+' vlan '+n+' lock-learning',False)
        if any(security(n)[1]!='locked' for n in vlans):raise ValueError('EXOS lockdown not confirmed')
        stage='replace old FDB'
        exos_port_down(run('show ports '+port+' information detail'),port)
        for mac,n,v,flags in old:run('delete fdb '+mac+' vlan '+n,False)
        final=snapshot()
        if {(m,n,v) for m,n,v,f in final}!=new_keys:raise ValueError('EXOS final FDB mismatch')
        if any(security(n)[1]!='locked' for n in vlans):raise ValueError('EXOS final lockdown mismatch')
        exos_port_down(run('show ports '+port+' information detail'),port)
        entries=[{'mac':clean_mac(mac),'vlan':v,'role':'data' if role=='untagged' else 'voice'} for mac,n,v,role in new]
        return {'ok':True,'written':True,'saved':False,'mac':','.join(x['mac'] for x in entries),'macs':entries,'commands':journal}
    except Exception as exc:
        # Do not silently retry after a mutation. No automatic save.
        return {'ok':False,'uncertain':changed,'reason':'EXOS ['+stage+'] '+(str(exc) if isinstance(exc,ValueError) else 'SSH/CLI interrupted'),'commands':journal}


def sticky_write_main(argv):
    import ipaddress
    import set_sticky_scan as scanner
    parser=argparse.ArgumentParser();parser.add_argument('--sticky-write',choices=['write','save','save-current'],required=True)
    for name in ('host','user','port','protected','known-hosts'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--vendor',choices=['cisco','extreme'],default='cisco');parser.add_argument('--mac');parser.add_argument('--digest');parser.add_argument('--startup-digest');parser.add_argument('--allow-existing',action='store_true');parser.add_argument('--replace-macs',default='[]');parser.add_argument('--before-digest')
    a=parser.parse_args(argv);child=None
    try:
        ipaddress.IPv4Address(a.host)
        if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,128}',a.user) or a.user.startswith('-') or not (scanner.EX_PORT if a.vendor=='extreme' else scanner.PORT).fullmatch(a.port):raise ValueError()
        protected=json.loads(a.protected)
        if not isinstance(protected,list) or not all(isinstance(x,str) for x in protected):raise ValueError()
        if a.sticky_write=='save' and (not sticky_mac_list(a.mac) or not re.fullmatch(r'[0-9a-f]{64}',a.digest or '')):raise ValueError()
        if a.sticky_write=='save' and not re.fullmatch(r'[0-9a-f]{64}',a.startup_digest or ''):raise ValueError()
        replace_macs=json.loads(a.replace_macs)
        if not (a.sticky_write=='write' and replace_macs is None) and (not isinstance(replace_macs,list) or len(replace_macs)>2 or any(not isinstance(m,str) or not MAC_DOT.fullmatch(m) for m in replace_macs) or len(set(replace_macs))!=len(replace_macs)):raise ValueError()
        if a.sticky_write=='save' and (replace_macs or not re.fullmatch(r'[0-9a-f]{64}',a.before_digest or '')):raise ValueError()
        if a.sticky_write=='write' and (a.allow_existing or a.before_digest):raise ValueError()
        password=sys.stdin.readline().rstrip('\r\n')
        if not password:raise ValueError()
        child=connect(a.host,a.user,password,a.vendor,known_hosts=a.known_hosts)
        child.delaybeforesend=0
        result=sticky_extreme_session(child,a.sticky_write,a.port,set(protected)) if a.vendor=='extreme' else sticky_cisco_session(child,a.sticky_write,a.port,{scanner.key(x) for x in protected},a.mac,a.digest,expected_startup=a.startup_digest,allow_existing=a.allow_existing,replace_macs=replace_macs,before_digest=a.before_digest)
    except Exception:
        result={'ok':False,'reason':'Входные данные или SSH-вход не подтверждены (проверьте доступность, Vault и ключ устройства)','commands':[]}
    finally:
        if child is not None:
            try:child.close(force=True)
            except Exception:pass
    print(json.dumps(result,ensure_ascii=False));return 0 if result['ok'] else 1


# ACTIONS-140 R13: live, targeted, strictly read-only port diagnostics.
def inspection_port(vendor, port):
    if not isinstance(port,str):raise ValueError('Invalid port')
    if vendor=='extreme' and re.fullmatch(r'\d{1,4}(?::\d{1,4})?',port):return port
    if vendor=='cisco' and re.fullmatch(r'(?i)(?:fa|gi|te|eth|fastethernet|gigabitethernet|tengigabitethernet|ethernet|twe|fo|twentyfivegige|fortygigabitethernet)\d+(?:/\d+){0,3}',port):return canonical_port(port)
    if vendor=='huawei':
        m=re.fullmatch(r'(?i)(eth|ethernet|gi|ge|gigabitethernet|xge|xgigabitethernet|10ge|25ge|40ge|100ge)(\d+(?:/\d+){1,3})',port)
        if m:
            kind={'eth':'Ethernet','ethernet':'Ethernet','gi':'GigabitEthernet','ge':'GigabitEthernet','gigabitethernet':'GigabitEthernet','xge':'XGigabitEthernet','xgigabitethernet':'XGigabitEthernet','10ge':'XGigabitEthernet','25ge':'25GE','40ge':'40GE','100ge':'100GE'}[m[1].lower()]
            return kind+' '+m[2]
    raise ValueError('Invalid physical port')


def inspection_redact(lines, secret):
    # Interface configuration can include authentication material (MACsec, 802.1X,
    # routing authentication). Never return matching lines or a Vault password.
    out=[]
    sensitive=re.compile(r'(?i)\b(?:password|passwd|passphrase|secret|key(?:-string|-chain|-id)?|authentication-key|community|cak|ckn|cipher|credential|private-key)\b')
    for line in lines:
        line=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',str(line))
        line=''.join(c for c in line if c=='\t' or ord(c)>=32 and ord(c)!=127)
        if sensitive.search(line):out.append('[строка с секретом скрыта]');continue
        if secret:line=line.replace(secret,'[скрыто]')
        out.append(line)
    return out


def inspection_huawei_mac(lines,port):
    from set_sticky_scan import vendor_key,HW_PORT,MAC
    target=vendor_key('huawei',port.replace(' ',''));rows=[]
    header=[x for x in lines if re.search(r'(?i)^\s*MAC Address\s+VLAN',x)]
    total=[x for x in lines if re.fullmatch(r'(?i)\s*Total items displayed\s*=\s*\d+\s*',x)]
    if len(header)!=1 or len(total)!=1:raise ValueError('MAC table format not recognized')
    mac_lines=[x for x in lines if MAC.search(x)]
    if len(mac_lines)!=int(total[0].split('=')[-1].strip()):raise ValueError('MAC table row count mismatch')
    for line in mac_lines:
        if MAC.search(line) and any(HW_PORT.fullmatch(t) and vendor_key('huawei',t)==target for t in line.split()):rows.append(line)
    return header+rows+['Записей выбранного порта: '+str(len(rows))]


def port_inspection_session(child,vendor,port,secret='',clock=time.monotonic):
    actual=inspection_port(vendor,port);journal=[];deadline=clock()+85
    from set_sticky_scan import ERROR,MORE_ERROR
    def run(command,setup=False,transform=None,validate=None):
        entry={'command':command,'status':'ok','output':[]};journal.append(entry)
        try:
            remaining=deadline-clock()
            if remaining<=0:raise TimeoutError()
            lines=run_command(child,command,timeout=max(1,min(25,remaining)))
            text='\n'.join(lines)
            if command_error(lines) or ERROR.search(text) or MORE_ERROR.search(text) or _STICKY_REJECT.search(text) or re.search(r'(?im)^\s*(?:error:|invalid command|failed\b|permission denied)',text):
                entry['status']='rejected';entry['output']=inspection_redact(lines,secret);return None
            if not setup and not text.strip():entry['status']='empty';return None
            if transform is not None:lines=transform(lines)
            clean=inspection_redact(lines,secret)
            if len('\n'.join(clean))>100000:
                entry['status']='truncated';entry['output']=['Вывод превышает безопасный лимит'];return None
            entry['output']=clean
            if validate is not None and not validate(lines):
                entry['status']='format-error';entry['output']=['Ответ не соответствует выбранному интерфейсу'];return None
            return lines
        except (pexpect.TIMEOUT,pexpect.EOF,TimeoutError):entry['status']='timeout/transport';raise
        except Exception:entry['status']='format-error';return None
    def config_target(lines):
        blocks=[x.strip()[10:] for x in lines if x.strip().lower().startswith('interface ')]
        return len(blocks)==1 and canonical_port(blocks[0].replace(' ','')).lower()==canonical_port(actual.replace(' ','')).lower()
    try:
        if run({'cisco':'terminal length 0','huawei':'screen-length 0 temporary','extreme':'disable clipaging'}[vendor],setup=True) is None:
            return {'ok':False,'reason':'Не удалось отключить постраничный вывод','commands':journal,'read_only':True}
        if vendor=='cisco':
            run('show running-config interface '+actual,validate=config_target)
            run('show interfaces '+actual+' switchport')
            run('show port-security interface '+actual)
            mac=run('show mac address-table interface '+actual)
            if mac is None and journal[-1]['status']=='rejected':
                if run('show mac-address-table interface '+actual) is not None:journal[-2]['status']='fallback'
        elif vendor=='huawei':
            run('display current-configuration interface '+actual,validate=config_target)
            run('display interface '+actual)
            for suffix in ('',' sticky',' security'):
                run('display mac-address'+suffix,transform=lambda lines:inspection_huawei_mac(lines,actual))
        else:
            run('show ports '+actual+' information detail')
            vlans=run('show vlan ports '+actual+' detail')
            run('show fdb ports '+actual)
            if vlans is not None:
                names=[]
                for line in vlans:
                    m=re.match(r'(?i)^\s*VLAN Interface with name ([A-Za-z0-9_.-]{1,32})\s+(?:created|configured)\b',line)
                    if m and not m[1].startswith('-') and m[1] not in names:names.append(m[1])
                if not names and not re.search(r'(?i)(?:no vlan|0 displayed|total number of vlan\(s\)\s*:\s*0)', '\n'.join(vlans)):
                    journal[-2]['status']='format-error'
                if len(names)>16:
                    journal[-2]['status']='truncated';names=names[:16]
                for name in names:run('show vlan '+name+' security')
    except (pexpect.TIMEOUT,pexpect.EOF,TimeoutError):pass
    ok=bool(journal) and all(x['status'] in ('ok','fallback') for x in journal)
    return {'ok':ok,'reason':'Проверка завершена' if ok else 'Проверка неполная: см. статусы команд','commands':journal,'read_only':True}


def port_inspection_main(argv):
    import ipaddress
    p=argparse.ArgumentParser();p.add_argument('--port-inspection',action='store_true',required=True)
    for name in ('host','user','port','known-hosts'):p.add_argument('--'+name,required=True)
    p.add_argument('--vendor',choices=['cisco','huawei','extreme'],required=True)
    a=p.parse_args(argv);child=None;password=None
    try:
        ipaddress.IPv4Address(a.host);inspection_port(a.vendor,a.port)
        if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,128}',a.user) or a.user.startswith('-'):raise ValueError()
        password=sys.stdin.readline().rstrip('\r\n')
        if not password:raise ValueError()
        child=connect(a.host,a.user,password,a.vendor,known_hosts=a.known_hosts);child.delaybeforesend=0
        result=port_inspection_session(child,a.vendor,a.port,password)
    except Exception:
        result={'ok':False,'reason':'SSH или входные данные не подтверждены','commands':[],'read_only':True}
    finally:
        if child is not None:
            try:child.close(force=True)
            except Exception:pass
    print(json.dumps(result,ensure_ascii=False));return 0 if result['ok'] else 1


def main():
    if "--port-inspection" in sys.argv[1:]:
        return port_inspection_main(sys.argv[1:])
    if "--sticky-write" in sys.argv[1:]:
        return sticky_write_main(sys.argv[1:])
    if "--security-check" in sys.argv[1:]:
        return security_main(sys.argv[1:])
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--vendor", required=True, choices=("cisco", "huawei", "extreme"))
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    password = sys.stdin.readline().rstrip("\r\n")
    result = {
        "ok": False,
        "switch": args.name,
        "host": args.host,
        "vendor": args.vendor,
        "ports": [],
        "command_failures": [],
        "command_timings_ms": {},
    }
    child = None
    total_started = time.monotonic()
    try:
        login_started = time.monotonic()
        child = connect(args.host, args.user, password, args.vendor)
        result["ssh_login_ms"] = int((time.monotonic() - login_started) * 1000)
        ports, failures, timings, config_status = collect_extended(child, args.vendor, total_started)
        result["config_mac_status"] = config_status
        result["snapshot_schema"] = 140
        result["ports"] = ports
        result["command_failures"] = failures
        result["command_timings_ms"] = timings
        result["cli_elapsed_ms"] = int((time.monotonic() - total_started) * 1000)
        result["ok"] = True
        result["status"] = "OK"
        save_result(args.output, result)
        return 0
    except Exception as exc:
        result["cli_elapsed_ms"] = int((time.monotonic() - total_started) * 1000)
        result["status"] = "ERROR"
        result["error"] = str(exc)
        save_result(args.output, result)
        return 2
    finally:
        if child is not None:
            try:
                child.sendline("exit")
                child.close(force=True)
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())


