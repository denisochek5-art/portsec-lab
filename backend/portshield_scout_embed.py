#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Встроенный блок разведчика мусора и охраны (v2) внизу страницы Port Shield.

Внешне полностью повторяет стеклянную 6-колоночную таблицу Port Shield и кнопку «outlook end».
Автоматически разделяет старый порт («СТАРЫЙ · МУСОР») и новый порт («НОВЫЙ · ОХРАНА»),
подтягивает все устройства на каждом найденном порту и умеет отрабатывать всю цепочку
одной кнопкой со всеми встроенными паузами и проверками для Cisco, Huawei и Extreme.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time

from flask import jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
import pexpect

MARKER_ID = "ps-scout-embed-v3"

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MAC_RE = re.compile(
    r"(?i)(?<![0-9a-f])(?:"
    r"[0-9a-f]{4}[.:-][0-9a-f]{4}[.:-][0-9a-f]{4}"
    r"|[0-9a-f]{2}(?::[0-9a-f]{2}){5}"
    r"|[0-9a-f]{2}(?:-[0-9a-f]{2}){5}"
    r"|[0-9a-f]{12}"
    r")(?![0-9a-f])"
)
PROMPT_RE = (
    r"(?m)(?:^|(?<=\r))(?:"
    r"<[A-Za-z0-9_.-]{1,64}>"
    r"|(?:\* )?[A-Za-z0-9_.:-]{1,64}(?: [A-Za-z0-9_.:-]{1,32}){0,2} ?[>#]"
    r")[ \t\r]*$"
)
PROMPT_LINE_RE = re.compile(
    r"^(?:<[A-Za-z0-9_.-]{1,64}>|(?:\* )?[A-Za-z0-9_.:-]{1,64}(?: [A-Za-z0-9_.:-]{1,32}){0,2} ?[>#])[ \t]*$"
)
MORE_RE = r"(?i)(?:----\s*more\s*----|--\s*more\s*--|press\s*<space>\s*to\s*continue(?:\s+or\s+<q>\s+to\s+quit:?)?|press\s+any\s+key)"
MORE_RE_C = re.compile(MORE_RE)
ECHO_RE = re.compile(
    r"^(?:<[A-Za-z0-9_.-]{1,64}>|(?:\* )?[A-Za-z0-9_.:-]{1,64}(?: [A-Za-z0-9_.:-]{1,32}){0,2} ?[>#])?"
    r"\s*(?:show|display)\s+.*\|\s*include\s+",
    re.I,
)
PASS_PROMPT_RE = r"(?i)(?:password|passcode)(?:\s+for\s+[^\r\n:]{1,40})?\s*:"
AUTH_FAIL_RE = (
    r"(?i)(?:permission denied|authentication failed|auth fail|"
    r"access denied|login incorrect|wrong password|bad password|"
    r"error:\s*authentication)"
)
AUTH_FAIL_TEXT_RE = re.compile(AUTH_FAIL_RE)
CLI_ERR_RE = re.compile(
    r"(?i)(?:%\s*(?:invalid|incomplete|ambiguous|authorization|unrecognized)|"
    r"invalid input|unknown command|unrecognized command|wrong parameter|"
    r"too many parameters|incomplete command|ambiguous command|"
    r"error:\s*(?:unrecognized|wrong|incomplete|ambiguous|invalid)|"
    r"authorization failed|not authorized|syntax error)"
)

TIME_RE = re.compile(
    r"(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}(?:\s+\d{4})?\s+\d\d:\d\d:\d\d(?:\.\d+)?|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)",
    re.I,
)
CISCO_PORT_RE = re.compile(
    r"^(Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Eth|Ethernet|Po|Port-channel)(\d+(?:/\d+){0,2})$",
    re.I,
)
CISCO_VIOL_PORT_RE = re.compile(
    r"\bon\s+port\s+((?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Eth|Ethernet|Po|Port-channel)\s*\d+(?:/\d+){0,2})",
    re.I,
)
CISCO_PORT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9/])((?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Eth|Ethernet|Po|Port-channel)\d+(?:/\d+){0,2})(?![A-Za-z0-9/])",
    re.I,
)
CISCO_PHYS_PORT_RE = re.compile(
    r"^(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Eth|Ethernet)\d+(?:/\d+){0,2}$",
    re.I,
)
HW_PORT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9/])((?:Eth-Trunk\d+|(?:GigabitEthernet|XGigabitEthernet|FastEthernet|Ethernet|XGE|GE|FE|Eth)\d+/\d+/\d+))(?![A-Za-z0-9/])",
    re.I,
)
HW_PHYS_PORT_RE = re.compile(
    r"^(?:Eth(?:ernet)?|GE|XGE|FE)\d+/\d+/\d+$",
    re.I,
)
HW_OLD_PORT_RE = re.compile(
    r"(?i)\b(?:original[- ]?port|formerifdescname|former[- ]?port|old[- ]?port)\s*[:=]\s*([\w.:/\-]+)"
)
HW_NEW_PORT_RE = re.compile(
    r"(?i)(?:\b(?:flapping[ -]?port(?:\s*\d+)?|move[- ]?ports?|currentifdescname|new[- ]?port|interface)|(?<![a-z0-9_-])port)\s*[:=]\s*([\w.:/\-]+)"
)
HW_BETWEEN_RE = re.compile(
    r"(?i)\bbetween\s+port\s+([\w.:/\-]+)\s+and\s+port\s+([\w.:/\-]+)"
)
HW_VLAN_KV_RE = re.compile(r"(?i)\b(?:vlanid|vlan-id|vlan)\s*[:=]\s*(\d{1,4})\b")
HW_VLAN_IN_RE = re.compile(r"(?i)\bin\s+vlan\s+(\d{1,4})\b")
HW_ENTRY_TYPES = {
    "sticky", "security", "secure", "dynamic", "static", "blackhole",
    "authen", "auth", "mux", "snooping",
}
EX_PORT_TOKEN_RE = re.compile(r"^((?:\d+:)?\d+)(?:\([^)]*\))?$")
EX_SEC_LOG_RE = re.compile(
    r"(?i)\b(?:lock|blackhole|limit|drop|violation|security|secure|discard|learn|flap)\b"
)

CRED_CACHE_LOCK = threading.Lock()
CRED_CACHE = {}
TOKEN_TTL_SEC = 1800
STEP_TIMEOUT_SEC = 210


def dedup(items):
    out = []
    seen = set()
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def norm_vendor(dev):
    raw = dev.get("vendor")
    if raw is None:
        return "cisco"
    v = str(raw).strip().lower()
    if not v or v == "none":
        return "cisco"
    return v


def norm_mac_compact(value):
    return re.sub(r"[^0-9a-f]", "", str(value or "").lower())


def norm_mac_query(value):
    hx = norm_mac_compact(value)
    if len(hx) not in (4, 12):
        raise ValueError("Введите полный MAC (12 знаков) или последние 4 знака.")
    return hx


def format_mac_vendor(compact, vendor):
    if len(compact) != 12:
        return compact
    if vendor == "cisco":
        return "{}.{}.{}".format(compact[0:4], compact[4:8], compact[8:12])
    if vendor == "huawei":
        return "{}-{}-{}".format(compact[0:4], compact[4:8], compact[8:12])
    return ":".join(compact[i:i + 2] for i in range(0, 12, 2))


def extract_macs(line):
    out = []
    for m in MAC_RE.finditer(str(line or "")):
        hx = norm_mac_compact(m.group(0))
        if len(hx) == 12:
            out.append((m.group(0), hx))
    return out


def line_matches_mac(line, compact_q):
    for _, hx in extract_macs(line):
        if len(compact_q) == 12 and hx == compact_q:
            return True
        if len(compact_q) == 4 and hx.endswith(compact_q):
            return True
    return False


def first_matching_mac(line, compact_q):
    for raw, hx in extract_macs(line):
        if len(compact_q) == 12 and hx == compact_q:
            return raw, hx
        if len(compact_q) == 4 and hx.endswith(compact_q):
            return raw, hx
    return "", ""


def filter_tokens(vendor, hx):
    if vendor == "cisco":
        if len(hx) == 12:
            t = format_mac_vendor(hx, "cisco")
            return dedup([t, t.upper()])
        return dedup([hx, hx.upper()])
    if vendor == "huawei":
        if len(hx) == 12:
            t = format_mac_vendor(hx, "huawei")
            return dedup([t, t.upper()])
        return dedup([hx, hx.upper()])
    if len(hx) == 12:
        t = format_mac_vendor(hx, "extreme")
        return dedup([t, t.upper()])
    t = hx[0:2] + ":" + hx[2:4]
    return dedup([t, t.upper()])


def clean_lines(text, cmd):
    text = ANSI_RE.sub("", text or "")
    text = text.replace("\r", "")
    cmd_s = cmd.strip()
    out = []
    for raw in text.splitlines():
        had_more = bool(MORE_RE_C.search(raw))
        raw = MORE_RE_C.sub("", raw)
        raw = CTRL_RE.sub("", raw)
        s = raw.strip() if had_more else raw.rstrip()
        st = s.strip()
        if not st:
            continue
        if st == cmd_s:
            continue
        if ECHO_RE.match(st):
            continue
        out.append(s)
    if out and PROMPT_LINE_RE.match(out[-1]):
        out.pop()
    return out


def is_cli_err(lines, hx=None):
    if not lines or len(lines) > 8:
        return False
    if hx and any(line_matches_mac(x, hx) for x in lines):
        return False
    return bool(CLI_ERR_RE.search("\n".join(lines)))


def canon_cisco_port(port):
    s = re.sub(r"\s+", "", str(port or "").strip())
    m = CISCO_PORT_RE.match(s)
    if not m:
        return s
    pfx, num = m.group(1).lower(), m.group(2)
    mapping = {
        "fa": "Fa", "fastethernet": "Fa",
        "gi": "Gi", "gigabitethernet": "Gi",
        "te": "Te", "tengigabitethernet": "Te",
        "eth": "Eth", "ethernet": "Eth",
        "po": "Po", "port-channel": "Po",
    }
    return mapping.get(pfx, m.group(1)) + num


def canon_huawei_port(port):
    s = str(port or "").strip()
    low = s.lower()
    for long_p, short_p in (
        ("xgigabitethernet", "XGE"),
        ("gigabitethernet", "GE"),
        ("fastethernet", "FE"),
        ("ethernet", "Eth"),
    ):
        if low.startswith(long_p):
            return short_p + s[len(long_p):]
    if low.startswith("xge"):
        return "XGE" + s[3:]
    if low.startswith("ge"):
        return "GE" + s[2:]
    if low.startswith("fe"):
        return "FE" + s[2:]
    if low.startswith("eth-trunk"):
        return "Eth-Trunk" + s[9:]
    if low.startswith("eth"):
        return "Eth" + s[3:]
    return s


def expand_huawei_port(port):
    c = canon_huawei_port(port)
    if c.startswith("XGE"):
        return "XGigabitEthernet" + c[3:]
    if c.startswith("GE"):
        return "GigabitEthernet" + c[2:]
    if c.startswith("FE"):
        return "FastEthernet" + c[2:]
    if c.startswith("Eth-Trunk"):
        return c
    if c.startswith("Eth"):
        return "Ethernet" + c[3:]
    return c


def port_key(vendor, port):
    if vendor == "cisco":
        return canon_cisco_port(port).lower()
    if vendor == "huawei":
        return canon_huawei_port(port).lower()
    m = EX_PORT_TOKEN_RE.match(str(port or "").strip())
    return (m.group(1) if m else str(port or "").strip()).lower()


def is_transit_port(vendor, port):
    p = str(port or "").strip().lower()
    if vendor == "cisco":
        return p.startswith("po") or p.startswith("port-channel")
    if vendor == "huawei":
        return p.startswith("eth-trunk")
    return False


def is_port_protected(protected_ports, vendor, port, checker=None):
    if checker is not None:
        try:
            if checker(protected_ports, port):
                return True
        except Exception:
            pass
    if not protected_ports or not port:
        return False
    target = port_key(vendor, port)
    for item in protected_ports:
        if port_key(vendor, str(item)) == target:
            return True
    return False


def redact_secrets(text, secrets_list):
    s = str(text or "")
    for pw in secrets_list:
        if pw:
            s = s.replace(pw, "[REDACTED]")
    return s


def run_cmd(child, cmd, timeout):
    child.sendline(cmd)
    buf = ""
    for _ in range(30):
        st = child.expect([PROMPT_RE, MORE_RE, pexpect.EOF, pexpect.TIMEOUT], timeout=timeout)
        buf += child.before or ""
        if st == 0:
            return clean_lines(buf, cmd), None
        if st == 1:
            child.send(" ")
            continue
        if st == 2:
            return clean_lines(buf, cmd), "EOF"
        return clean_lines(buf, cmd), "TIMEOUT"
    return clean_lines(buf, cmd), "TOO_MANY_PAGES"


def ssh_args(vendor, host, user, pin_file, connect_timeout):
    args = [
        "-tt",
        "-o", "ConnectTimeout={}".format(connect_timeout),
        "-o", "NumberOfPasswordPrompts=1",
        "-o", "PreferredAuthentications=password,keyboard-interactive",
        "-o", "PubkeyAuthentication=no",
        "-o", "LogLevel=ERROR",
    ]
    if pin_file:
        args.extend([
            "-F", "/dev/null",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile={}".format(pin_file),
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "UpdateHostKeys=no",
        ])
    else:
        args.extend([
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
        ])
    if vendor == "cisco":
        args.extend([
            "-o", "KexAlgorithms=+diffie-hellman-group1-sha1,diffie-hellman-group14-sha1",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-o", "Ciphers=+aes128-cbc,3des-cbc",
        ])
    else:
        args.extend([
            "-o", "KexAlgorithms=+diffie-hellman-group14-sha1",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-o", "Ciphers=+aes128-cbc",
        ])
    args.append("{}@{}".format(user, host))
    return args


def add_hits(groups, label, lines, hx):
    hits = [x for x in lines if line_matches_mac(x, hx)]
    if not hits:
        return
    bucket = groups.setdefault(label, [])
    seen = set(bucket)
    for h in hits:
        if h not in seen:
            seen.add(h)
            bucket.append(h)


def collect_port_devices_cisco(child, port, timeout, mac_dash):
    entries = []
    seen = set()
    cmds = [
        "show port-security address interface {}".format(port),
        "{} interface {}".format("show mac-address-table" if mac_dash else "show mac address-table", port),
    ]
    for cmd in cmds:
        lines, err = run_cmd(child, cmd, min(timeout, 15))
        if err or is_cli_err(lines):
            continue
        for ln in lines:
            macs = extract_macs(ln)
            if not macs:
                continue
            _, mhx = macs[0]
            mfmt = format_mac_vendor(mhx, "cisco")
            vm = re.match(r"^\s*\*?\s*(\d{1,4})\b", ln)
            vlan = vm.group(1) if vm else ""
            low = ln.lower()
            if "sticky" in low:
                etype = "sticky"
            elif "secureconfigured" in low or "secure-configured" in low:
                etype = "secure_cfg"
            elif "securedynamic" in low or "secure-dynamic" in low:
                etype = "secure_dyn"
            elif "static" in low:
                etype = "static"
            else:
                etype = "dynamic"
            key = (mhx, vlan)
            if key in seen:
                continue
            seen.add(key)
            entries.append({"mac": mfmt, "mac_compact": mhx, "vlan": vlan, "type": etype, "is_blackhole": False})
    return entries


def collect_port_devices_huawei(child, port, timeout):
    entries = []
    seen = set()
    disp_port = expand_huawei_port(port)
    for base in ("display mac-address sticky", "display mac-address security", "display mac-address"):
        cmd = "{} {}".format(base, disp_port)
        lines, err = run_cmd(child, cmd, min(timeout, 15))
        if err or is_cli_err(lines):
            continue
        for ln in lines:
            macs = extract_macs(ln)
            if not macs:
                continue
            _, mhx = macs[0]
            mfmt = format_mac_vendor(mhx, "huawei")
            parts = ln.split()
            vlan = ""
            etype = ""
            for tok in parts:
                if norm_mac_compact(tok) == mhx:
                    continue
                low = tok.lower()
                if not etype and low in HW_ENTRY_TYPES:
                    etype = low
                    continue
                if not vlan:
                    vm = re.match(r"^(\d{1,4})(?:/[-0-9]+){0,2}$", tok)
                    if vm and 1 <= int(vm.group(1)) <= 4094:
                        vlan = str(int(vm.group(1)))
            if not etype:
                if "sticky" in base:
                    etype = "sticky"
                elif "security" in base:
                    etype = "security"
                else:
                    etype = "dynamic"
            key = (mhx, vlan)
            if key in seen:
                continue
            seen.add(key)
            entries.append({"mac": mfmt, "mac_compact": mhx, "vlan": vlan, "type": etype, "is_blackhole": etype == "blackhole"})
    return entries


def collect_port_devices_extreme(child, port, timeout):
    entries = []
    seen = set()
    cmd = "show fdb ports {}".format(port)
    lines, err = run_cmd(child, cmd, min(timeout, 15))
    if err or is_cli_err(lines):
        return entries
    for ln in lines:
        parts = ln.split()
        if len(parts) < 5 or not MAC_RE.fullmatch(parts[0]):
            continue
        mhx = norm_mac_compact(parts[0])
        mfmt = format_mac_vendor(mhx, "extreme")
        vm = re.search(r"\((\d+)\)$", parts[1])
        vlan = vm.group(1) if vm else parts[1]
        flags = "".join(parts[3:-1]).lower()
        if "b" in flags:
            etype = "blackhole"
        elif "l" in flags:
            etype = "lockdown"
        elif "d" in flags:
            etype = "dynamic"
        elif "p" in flags:
            etype = "permanent"
        elif "s" in flags:
            etype = "static"
        else:
            etype = "fdb"
        key = (mhx, vlan)
        if key in seen:
            continue
        seen.add(key)
        entries.append({"mac": mfmt, "mac_compact": mhx, "vlan": vlan, "type": etype, "is_blackhole": etype == "blackhole"})
    return entries


def extract_candidate_ports_from_groups(vendor, groups):
    ports = []
    for label, lines in (groups or {}).items():
        for ln in lines:
            if vendor == "cisco":
                pm = CISCO_VIOL_PORT_RE.search(ln)
                if pm:
                    p = canon_cisco_port(pm.group(1))
                    if CISCO_PHYS_PORT_RE.match(p):
                        ports.append(p)
                else:
                    pm2 = CISCO_PORT_TOKEN_RE.search(ln)
                    if pm2:
                        p = canon_cisco_port(pm2.group(1))
                        if CISCO_PHYS_PORT_RE.match(p):
                            ports.append(p)
            elif vendor == "huawei":
                for m in HW_PORT_TOKEN_RE.finditer(ln):
                    p = canon_huawei_port(m.group(1))
                    if HW_PHYS_PORT_RE.match(p):
                        ports.append(p)
            else:
                parts = ln.split()
                if len(parts) >= 5 and MAC_RE.fullmatch(parts[0]):
                    pm = EX_PORT_TOKEN_RE.match(parts[-1])
                    if pm:
                        ports.append(pm.group(1))
    return dedup(ports)[:8]


def collect_cisco(child, hx, timeout):
    tokens = filter_tokens("cisco", hx)
    groups = {}
    warnings = []
    ok_cmds = 0
    run_cmd(child, "terminal length 0", min(timeout, 8))
    mac_dash = False

    for f in tokens:
        cmd = "show logging | include {}".format(f)
        lines, err = run_cmd(child, cmd, timeout)
        if err:
            warnings.append("{}: {}".format(cmd, err))
            break
        if is_cli_err(lines, hx):
            warnings.append("show logging | include не поддержан")
            break
        ok_cmds += 1
        add_hits(groups, "show logging", lines, hx)

    for f in tokens:
        prefix = "show mac-address-table static" if mac_dash else "show mac address-table static"
        cmd = "{} | include {}".format(prefix, f)
        lines, err = run_cmd(child, cmd, timeout)
        if not err and is_cli_err(lines, hx) and not mac_dash:
            mac_dash = True
            cmd = "show mac-address-table static | include {}".format(f)
            lines, err = run_cmd(child, cmd, timeout)
        if err:
            warnings.append("{}: {}".format(cmd, err))
            break
        if is_cli_err(lines, hx):
            warnings.append("mac static | include не поддержан")
            break
        ok_cmds += 1
        add_hits(groups, "mac static", lines, hx)

    for f in tokens:
        prefix = "show mac-address-table" if mac_dash else "show mac address-table"
        cmd = "{} | include {}".format(prefix, f)
        lines, err = run_cmd(child, cmd, timeout)
        if not err and is_cli_err(lines, hx) and not mac_dash:
            mac_dash = True
            cmd = "show mac-address-table | include {}".format(f)
            lines, err = run_cmd(child, cmd, timeout)
        if err:
            warnings.append("{}: {}".format(cmd, err))
            break
        if is_cli_err(lines, hx):
            warnings.append("mac table | include не поддержан")
            break
        ok_cmds += 1
        add_hits(groups, "mac table", lines, hx)

    for f in tokens:
        cmd = "show port-security address | include {}".format(f)
        lines, err = run_cmd(child, cmd, timeout)
        if err:
            warnings.append("{}: {}".format(cmd, err))
            break
        if is_cli_err(lines, hx):
            warnings.append("port-security | include не поддержан")
            break
        ok_cmds += 1
        add_hits(groups, "port-security", lines, hx)

    port_devices = {}
    if groups:
        for p in extract_candidate_ports_from_groups("cisco", groups):
            port_devices[port_key("cisco", p)] = collect_port_devices_cisco(child, p, timeout, mac_dash)
    return groups, warnings, ok_cmds, port_devices


def collect_huawei(child, hx, timeout):
    tokens = filter_tokens("huawei", hx)
    groups = {}
    warnings = []
    ok_cmds = 0
    run_cmd(child, "screen-length 0 temporary", min(timeout, 8))
    for base in ("display logbuffer", "display trapbuffer", "display mac-address"):
        for f in tokens:
            cmd = "{} | include {}".format(base, f)
            lines, err = run_cmd(child, cmd, timeout)
            if err:
                warnings.append("{}: {}".format(cmd, err))
                break
            if is_cli_err(lines, hx):
                warnings.append("{} | include не поддержан".format(base))
                break
            ok_cmds += 1
            add_hits(groups, base, lines, hx)

    for base in ("display mac-address sticky", "display mac-address security"):
        need_full = False
        for f in tokens:
            cmd = "{} | include {}".format(base, f)
            lines, err = run_cmd(child, cmd, timeout)
            if err:
                warnings.append("{}: {}".format(cmd, err))
                break
            if is_cli_err(lines, hx):
                need_full = True
                break
            ok_cmds += 1
            add_hits(groups, base, lines, hx)
        if need_full:
            lines, err = run_cmd(child, base, max(timeout, 30))
            if err or is_cli_err(lines, hx):
                warnings.append("{} не поддержан/ошибка".format(base))
            else:
                ok_cmds += 1
                add_hits(groups, base, lines, hx)

    port_devices = {}
    if groups:
        for p in extract_candidate_ports_from_groups("huawei", groups):
            port_devices[port_key("huawei", p)] = collect_port_devices_huawei(child, p, timeout)
    return groups, warnings, ok_cmds, port_devices


def collect_extreme(child, hx, timeout):
    tokens = filter_tokens("extreme", hx)
    groups = {}
    warnings = []
    ok_cmds = 0
    run_cmd(child, "disable clipaging", min(timeout, 8))
    for f in tokens:
        cmd = "show log | include {}".format(f)
        lines, err = run_cmd(child, cmd, timeout)
        if err:
            warnings.append("{}: {}".format(cmd, err))
            break
        if is_cli_err(lines, hx):
            warnings.append("EXOS не поддержал show log | include")
            break
        ok_cmds += 1
        add_hits(groups, "show log", lines, hx)

    for cmd, label in (("show fdb blackhole", "show fdb blackhole"), ("show fdb", "show fdb")):
        lines, err = run_cmd(child, cmd, max(timeout, 30))
        if err:
            warnings.append("{}: {}".format(cmd, err))
        elif is_cli_err(lines, hx):
            warnings.append("{} вернул ошибку".format(cmd))
        else:
            ok_cmds += 1
            add_hits(groups, label, lines, hx)

    port_devices = {}
    if groups:
        for p in extract_candidate_ports_from_groups("extreme", groups):
            port_devices[port_key("extreme", p)] = collect_port_devices_extreme(child, p, timeout)
    return groups, warnings, ok_cmds, port_devices


def attach_port_meta(row, port_devices, vendor):
    pk = port_key(vendor, row.get("port") or "")
    devs = list((port_devices or {}).get(pk) or [])
    if not devs and row.get("mac"):
        devs = [{
            "mac": row.get("mac"),
            "mac_compact": row.get("mac_compact", ""),
            "vlan": row.get("vlan", ""),
            "type": row.get("entry_type", ""),
            "is_blackhole": row.get("entry_type") == "blackhole",
        }]
    row["devices_on_port"] = devs
    row["has_blackhole"] = bool(row.get("entry_type") == "blackhole" or any(d.get("is_blackhole") for d in devs))
    return row


def parse_cisco_findings(dev, groups, hx, protected_checker=None, port_devices=None):
    vendor = "cisco"
    switch = str(dev.get("name") or dev.get("host") or "").strip()
    host = str(dev.get("host") or "").strip()
    user = str(dev.get("user") or "").strip()
    protected_ports = dev.get("protected_ports") or []
    tail_map = {}
    viol_map = {}
    info_list = []

    for label in ("port-security", "mac static", "mac table"):
        for line in groups.get(label) or []:
            _, mac_hx = first_matching_mac(line, hx)
            if not mac_hx:
                continue
            mac_fmt = format_mac_vendor(mac_hx, vendor)
            vm = re.match(r"^\s*\*?\s*(\d{1,4})\b", line)
            vlan = vm.group(1) if vm else ""
            pm = CISCO_PORT_TOKEN_RE.search(line)
            port = canon_cisco_port(pm.group(1)) if pm else ""
            low = line.lower()
            if "securesticky" in low or "secure-sticky" in low or "sticky" in low:
                etype = "sticky"
                prio = 3
            elif "secureconfigured" in low or "secure-configured" in low:
                etype = "secure_configured"
                prio = 2
            elif "securedynamic" in low or "secure-dynamic" in low:
                etype = "secure_dynamic"
                prio = 1
            elif label == "mac static" or re.search(r"\bstatic\b", low):
                etype = "static"
                prio = 2
            else:
                etype = "dynamic"
                prio = 0

            transit = is_transit_port(vendor, port)
            prot = is_port_protected(protected_ports, vendor, port, protected_checker)
            is_phys = bool(CISCO_PHYS_PORT_RE.match(port))

            row = {
                "switch": switch, "host": host, "user": user, "vendor": vendor,
                "port": port, "mac": mac_fmt, "mac_compact": mac_hx, "vlan": vlan,
                "entry_type": etype, "source": label, "raw": line,
                "is_transit": transit, "protected": prot, "event_count": 1, "last_seen": "",
                "role": "old_garbage",
            }
            attach_port_meta(row, port_devices, vendor)
            key = (host, port_key(vendor, port), mac_hx)
            if etype in ("sticky", "static") and port and is_phys and not transit and not prot and vlan:
                prev = tail_map.get(key)
                if prev is None or prio > prev.get("_prio", -1):
                    row["_prio"] = prio
                    row["action_plan"] = "cisco_one_button"
                    row["action_label"] = "outlook end"
                    row["status_text"] = "СТАРЫЙ · МУСОР"
                    row["entry_type_exec"] = "sticky"
                    tail_map[key] = row
            else:
                if transit:
                    row["note"] = "Магистраль / Port-Channel"
                elif prot:
                    row["note"] = "Защищённый порт"
                elif etype == "secure_configured":
                    row["note"] = "SecureConfigured (вручную)"
                elif not vlan:
                    row["note"] = "Не определён VLAN"
                else:
                    row["note"] = "Живая запись ({})".format(etype)
                if etype == "dynamic" or key not in tail_map:
                    info_list.append(row)

    for line in groups.get("show logging") or []:
        _, mac_hx = first_matching_mac(line, hx)
        if not mac_hx:
            continue
        mac_fmt = format_mac_vendor(mac_hx, vendor)
        low = line.lower()
        is_viol = ("psecure_violation" in low) or ("port_security" in low and "violation" in low)
        pm = CISCO_VIOL_PORT_RE.search(line)
        port = canon_cisco_port(pm.group(1)) if pm else ""
        tm = TIME_RE.search(line)
        ts = tm.group(0).strip() if tm else ""
        transit = is_transit_port(vendor, port)
        prot = is_port_protected(protected_ports, vendor, port, protected_checker)
        is_phys = bool(CISCO_PHYS_PORT_RE.match(port))

        if is_viol and port and is_phys and not transit and not prot:
            key = (host, port_key(vendor, port), mac_hx)
            if key in viol_map:
                viol_map[key]["event_count"] += 1
                if ts:
                    viol_map[key]["last_seen"] = ts
                viol_map[key]["raw"] = line
            else:
                vrow = {
                    "switch": switch, "host": host, "user": user, "vendor": vendor,
                    "port": port, "mac": mac_fmt, "mac_compact": mac_hx, "vlan": "LOG",
                    "entry_type": "violation", "entry_type_exec": "violation",
                    "source": "show logging", "raw": line, "is_transit": False, "protected": False,
                    "event_count": 1, "last_seen": ts,
                    "action_plan": "cisco_one_button", "action_label": "outlook end",
                    "status_text": "НОВЫЙ · ОХРАНА", "role": "new_security",
                }
                attach_port_meta(vrow, port_devices, vendor)
                viol_map[key] = vrow
        else:
            info_list.append({
                "switch": switch, "host": host, "user": user, "vendor": vendor,
                "port": port or "—", "mac": mac_fmt, "mac_compact": mac_hx, "vlan": "LOG",
                "entry_type": "log", "source": "show logging", "raw": line,
                "is_transit": transit, "protected": prot, "event_count": 1, "last_seen": ts,
                "note": "Защищённый/транзитный порт" if (transit or prot) else "Журнал Cisco",
            })

    tail_keys = set(tail_map.keys())
    dedup_info = []
    seen_info = set()
    for item in info_list:
        ik = (item["host"], port_key(vendor, item["port"]), item["mac_compact"], item["source"], item["entry_type"])
        if item["source"] != "show logging" and (item["host"], port_key(vendor, item["port"]), item["mac_compact"]) in tail_keys:
            continue
        if ik not in seen_info:
            seen_info.add(ik)
            dedup_info.append(item)

    tails = list(tail_map.values())
    for t in tails:
        t.pop("_prio", None)
    return tails, list(viol_map.values()), dedup_info


def parse_huawei_mac_line(line, hx):
    _, mac_hx = first_matching_mac(line, hx)
    if not mac_hx:
        return None
    parts = line.split()
    vlan = ""
    etype = ""
    port = ""
    for tok in parts:
        if norm_mac_compact(tok) == mac_hx:
            continue
        low = tok.lower()
        if not etype and low in HW_ENTRY_TYPES:
            etype = low
            continue
        if not port:
            pm = HW_PORT_TOKEN_RE.search(tok)
            if pm:
                port = canon_huawei_port(pm.group(1))
                continue
        if not vlan:
            vm = re.match(r"^(\d{1,4})(?:/[-0-9]+){0,2}$", tok)
            if vm and 1 <= int(vm.group(1)) <= 4094:
                vlan = str(int(vm.group(1)))
    return {
        "mac_compact": mac_hx,
        "mac": format_mac_vendor(mac_hx, "huawei"),
        "vlan": vlan,
        "entry_type": etype or "fdb",
        "port": port,
        "raw": line,
    }


def parse_huawei_findings(dev, groups, hx, protected_checker=None, port_devices=None):
    vendor = "huawei"
    switch = str(dev.get("name") or dev.get("host") or "").strip()
    host = str(dev.get("host") or "").strip()
    user = str(dev.get("user") or "").strip()
    protected_ports = dev.get("protected_ports") or []
    tail_map = {}
    viol_map = {}
    info_list = []
    known_vlans = {}

    # Собрать VLAN со всех уже прочитанных устройств на портах
    for pk, devs in (port_devices or {}).items():
        for d in devs:
            if d.get("mac_compact") and d.get("vlan"):
                known_vlans.setdefault(d["mac_compact"], str(d["vlan"]))

    for label in ("display mac-address sticky", "display mac-address security", "display mac-address"):
        for line in groups.get(label) or []:
            parsed = parse_huawei_mac_line(line, hx)
            if not parsed:
                continue
            mac_hx = parsed["mac_compact"]
            vlan = parsed["vlan"]
            if vlan:
                known_vlans.setdefault(mac_hx, vlan)
            port = parsed["port"]
            etype = parsed["entry_type"]
            if label == "display mac-address sticky" and etype == "fdb":
                etype = "sticky"
            elif label == "display mac-address security" and etype == "fdb":
                etype = "security"
            transit = is_transit_port(vendor, port)
            prot = is_port_protected(protected_ports, vendor, port, protected_checker)
            is_phys = bool(HW_PHYS_PORT_RE.match(port))

            row = {
                "switch": switch, "host": host, "user": user, "vendor": vendor,
                "port": port or "—", "mac": parsed["mac"], "mac_compact": mac_hx, "vlan": vlan,
                "entry_type": etype, "source": label, "raw": line,
                "is_transit": transit, "protected": prot, "event_count": 1, "last_seen": "",
                "role": "old_garbage",
            }
            attach_port_meta(row, port_devices, vendor)
            key = (host, port_key(vendor, port), mac_hx)
            if etype in ("sticky", "security", "secure") and port and is_phys and not transit and not prot and vlan:
                prev = tail_map.get(key)
                prio = 3 if etype == "sticky" else 2
                if prev is None or prio > prev.get("_prio", -1):
                    row["_prio"] = prio
                    row["action_plan"] = "huawei_phase_auto"
                    row["action_label"] = "outlook end"
                    row["phase2_label"] = "Сохранить"
                    row["status_text"] = "СТАРЫЙ · МУСОР"
                    row["entry_type_exec"] = etype
                    tail_map[key] = row
            elif etype == "blackhole" and port and not transit and not prot:
                row["status_text"] = "СТАРЫЙ · BLACKHOLE"
                row["note"] = "Blackhole Huawei — вручную"
                row["no_auto_button"] = True
                row["_prio"] = 1
                tail_map[key] = row
            else:
                if transit:
                    row["note"] = "Eth-Trunk / магистраль"
                elif prot:
                    row["note"] = "Защищённый порт"
                elif etype in ("sticky", "security", "secure") and not vlan:
                    row["note"] = "Не определён VLAN"
                else:
                    row["note"] = "Обычная запись ({})".format(etype)
                info_list.append(row)

    for label in ("display logbuffer", "display trapbuffer"):
        for line in groups.get(label) or []:
            _, mac_hx = first_matching_mac(line, hx)
            if not mac_hx:
                continue
            low = line.lower()
            is_flap = ("portsecstaticflp" in low) or ("flap" in low and "mac" in low) or ("static" in low and "conflict" in low)
            tm = TIME_RE.search(line)
            ts = tm.group(0).strip() if tm else ""
            vm = HW_VLAN_KV_RE.search(line) or HW_VLAN_IN_RE.search(line)
            vlan = vm.group(1) if vm else known_vlans.get(mac_hx, "")

            new_port = ""
            old_port = ""
            ports = []
            nm = HW_NEW_PORT_RE.search(line)
            om = HW_OLD_PORT_RE.search(line)
            if nm:
                cand = canon_huawei_port(nm.group(1))
                if HW_PHYS_PORT_RE.match(cand):
                    new_port = cand
                    ports.append(cand)
            if om:
                cand = canon_huawei_port(om.group(1))
                if HW_PHYS_PORT_RE.match(cand):
                    old_port = cand
                    ports.append(cand)
            bm = HW_BETWEEN_RE.search(line)
            if bm:
                for grp in (bm.group(1), bm.group(2)):
                    cand = canon_huawei_port(grp)
                    if HW_PHYS_PORT_RE.match(cand):
                        ports.append(cand)
            if not ports:
                for m in HW_PORT_TOKEN_RE.finditer(line):
                    cand = canon_huawei_port(m.group(1))
                    if HW_PHYS_PORT_RE.match(cand):
                        ports.append(cand)
            ports = dedup(ports)

            if is_flap and ports:
                target_port = new_port or ports[0]
                transit = is_transit_port(vendor, target_port)
                prot = is_port_protected(protected_ports, vendor, target_port, protected_checker)
                if not transit and not prot:
                    key = (host, port_key(vendor, target_port), mac_hx)
                    if key in viol_map:
                        viol_map[key]["event_count"] += 1
                        if ts:
                            viol_map[key]["last_seen"] = ts
                        if vlan and not viol_map[key]["vlan"]:
                            viol_map[key]["vlan"] = vlan
                            viol_map[key]["needs_vlan"] = False
                    else:
                        rec = {
                            "switch": switch, "host": host, "user": user, "vendor": vendor,
                            "port": target_port, "mac": format_mac_vendor(mac_hx, vendor),
                            "mac_compact": mac_hx, "vlan": vlan,
                            "entry_type": "static-flap", "entry_type_exec": "static-flap",
                            "source": label, "raw": line, "is_transit": False, "protected": False,
                            "event_count": 1, "last_seen": ts,
                            "status_text": "НОВЫЙ · ОХРАНА", "role": "new_security",
                            "action_plan": "huawei_phase_auto", "action_label": "outlook end",
                            "phase2_label": "Сохранить",
                        }
                        if not vlan:
                            rec["needs_vlan"] = True
                            rec["note"] = "Укажите VLAN"
                        attach_port_meta(rec, port_devices, vendor)
                        viol_map[key] = rec

                # Если в логе явно указан старый порт (например Original-Port=GE0/0/44) и его ещё нет в мусоре — показать его отдельной строкой «СТАРЫЙ · МУСОР»!
                if old_port and port_key(vendor, old_port) != port_key(vendor, target_port):
                    old_tr = is_transit_port(vendor, old_port)
                    old_pr = is_port_protected(protected_ports, vendor, old_port, protected_checker)
                    old_key = (host, port_key(vendor, old_port), mac_hx)
                    if not old_tr and not old_pr and old_key not in tail_map:
                        old_vlan = vlan
                        if not old_vlan:
                            for d in (port_devices or {}).get(port_key(vendor, old_port)) or []:
                                if d.get("vlan"):
                                    old_vlan = str(d["vlan"])
                                    break
                        orec = {
                            "switch": switch, "host": host, "user": user, "vendor": vendor,
                            "port": old_port, "mac": format_mac_vendor(mac_hx, vendor),
                            "mac_compact": mac_hx, "vlan": old_vlan,
                            "entry_type": "sticky", "entry_type_exec": "sticky",
                            "source": label + " (старый порт)", "raw": line,
                            "is_transit": False, "protected": False,
                            "event_count": 1, "last_seen": ts,
                            "status_text": "СТАРЫЙ · МУСОР", "role": "old_garbage",
                            "action_plan": "huawei_phase_auto", "action_label": "outlook end",
                            "phase2_label": "Сохранить",
                            "_prio": 2,
                        }
                        if not old_vlan:
                            orec["needs_vlan"] = True
                            orec["note"] = "Укажите VLAN"
                        attach_port_meta(orec, port_devices, vendor)
                        tail_map[old_key] = orec
                continue

            info_list.append({
                "switch": switch, "host": host, "user": user, "vendor": vendor,
                "port": ports[0] if ports else "—", "mac": format_mac_vendor(mac_hx, vendor),
                "mac_compact": mac_hx, "vlan": vlan or "LOG", "entry_type": "log",
                "source": label, "raw": line, "is_transit": False, "protected": False,
                "event_count": 1, "last_seen": ts, "note": "Журнал Huawei",
            })

    tail_keys = set(tail_map.keys())
    dedup_info = []
    seen_info = set()
    for item in info_list:
        ik = (item["host"], port_key(vendor, item["port"]), item["mac_compact"], item["source"], item["entry_type"])
        if item["source"].startswith("display mac-address") and (item["host"], port_key(vendor, item["port"]), item["mac_compact"]) in tail_keys:
            continue
        if ik not in seen_info:
            seen_info.add(ik)
            dedup_info.append(item)

    tails = list(tail_map.values())
    for t in tails:
        t.pop("_prio", None)
    return tails, list(viol_map.values()), dedup_info


def parse_extreme_fdb_line(line, hx):
    parts = str(line).split()
    if len(parts) < 5 or not MAC_RE.fullmatch(parts[0]):
        return None
    mac_hx = norm_mac_compact(parts[0])
    if len(mac_hx) != 12:
        return None
    if len(hx) == 12 and mac_hx != hx:
        return None
    if len(hx) == 4 and not mac_hx.endswith(hx):
        return None
    vlan_token = parts[1]
    vm = re.search(r"\((\d+)\)$", vlan_token)
    vlan = vm.group(1) if vm else vlan_token
    flags = "".join(parts[3:-1]).lower()
    if "b" in flags:
        etype = "blackhole"
    elif "l" in flags:
        etype = "lockdown"
    elif "d" in flags:
        etype = "dynamic"
    elif "p" in flags:
        etype = "permanent"
    elif "s" in flags:
        etype = "static"
    else:
        etype = "fdb"
    pm = EX_PORT_TOKEN_RE.match(parts[-1])
    if not pm:
        return None
    port = pm.group(1)
    return {
        "mac_compact": mac_hx, "mac": format_mac_vendor(mac_hx, "extreme"),
        "vlan": vlan, "entry_type": etype, "port": port, "flags": flags, "raw": line,
    }


def parse_extreme_findings(dev, groups, hx, protected_checker=None, port_devices=None):
    vendor = "extreme"
    switch = str(dev.get("name") or dev.get("host") or "").strip()
    host = str(dev.get("host") or "").strip()
    user = str(dev.get("user") or "").strip()
    protected_ports = dev.get("protected_ports") or []
    tail_map = {}
    bh_map = {}
    viol_list = []
    info_list = []

    for label in ("show fdb blackhole", "show fdb"):
        for line in groups.get(label) or []:
            parsed = parse_extreme_fdb_line(line, hx)
            if not parsed:
                continue
            port = parsed["port"]
            etype = parsed["entry_type"]
            vlan = parsed["vlan"]
            mac_hx = parsed["mac_compact"]
            if label == "show fdb blackhole" and etype != "blackhole":
                etype = "blackhole"
            prot = is_port_protected(protected_ports, vendor, port, protected_checker)
            row = {
                "switch": switch, "host": host, "user": user, "vendor": vendor,
                "port": port, "mac": parsed["mac"], "mac_compact": mac_hx, "vlan": vlan,
                "entry_type": etype, "source": label, "raw": line,
                "is_transit": False, "protected": prot, "event_count": 1, "last_seen": "",
                "role": "old_garbage",
            }
            attach_port_meta(row, port_devices, vendor)
            key = (host, port_key(vendor, port), mac_hx, vlan)
            if etype == "blackhole" and not prot and re.fullmatch(r"\d{1,4}", str(vlan)):
                row["entry_type_exec"] = "blackhole"
                row["action_label"] = "outlook end"
                row["phase2_label"] = "Закрепить"
                row["action_plan"] = "extreme_blackhole_auto"
                row["status_text"] = "НОВЫЙ · BLACKHOLE"
                row["role"] = "new_security"
                row["has_blackhole"] = True
                bh_map[key] = row
            elif etype == "lockdown" and not prot and re.fullmatch(r"\d{1,4}", str(vlan)):
                if key not in tail_map:
                    row["entry_type_exec"] = "lockdown"
                    row["action_label"] = "outlook end"
                    row["phase2_label"] = "Закрепить"
                    row["action_plan"] = "extreme_phase_auto"
                    row["status_text"] = "СТАРЫЙ · МУСОР"
                    row["role"] = "old_garbage"
                    tail_map[key] = row
            else:
                if prot:
                    row["note"] = "Защищённый порт"
                elif etype in ("permanent", "static"):
                    row["note"] = "Статическая запись EXOS"
                elif etype in ("blackhole", "lockdown"):
                    row["note"] = "Не распознан VLAN ({})".format(vlan)
                else:
                    row["note"] = "Динамическая запись"
                info_list.append(row)

    for line in groups.get("show log") or []:
        _, mac_hx = first_matching_mac(line, hx)
        if not mac_hx:
            continue
        tm = TIME_RE.search(line)
        ts = tm.group(0).strip() if tm else ""
        if EX_SEC_LOG_RE.search(line):
            vrow = {
                "switch": switch, "host": host, "user": user, "vendor": vendor,
                "port": "—", "mac": format_mac_vendor(mac_hx, vendor),
                "mac_compact": mac_hx, "vlan": "LOG", "entry_type": "extreme_log",
                "source": "show log", "raw": line, "is_transit": False, "protected": False,
                "event_count": 1, "last_seen": ts,
                "status_text": "НОВЫЙ · ОХРАНА", "role": "new_security",
                "no_auto_button": True, "note": "Проверьте порт в таблице выше",
            }
            attach_port_meta(vrow, port_devices, vendor)
            viol_list.append(vrow)
        else:
            info_list.append({
                "switch": switch, "host": host, "user": user, "vendor": vendor,
                "port": "—", "mac": format_mac_vendor(mac_hx, vendor),
                "mac_compact": mac_hx, "vlan": "LOG", "entry_type": "log",
                "source": "show log", "raw": line, "is_transit": False, "protected": False,
                "event_count": 1, "last_seen": ts, "note": "Журнал EXOS",
            })

    bh_keys = set(bh_map.keys())
    # Если порт уже в blackhole, не дублировать его в tail_map
    for bk in bh_keys:
        tail_map.pop(bk, None)
    used_keys = set(tail_map.keys()) | bh_keys
    dedup_info = []
    seen_info = set()
    for item in info_list:
        tk = (item["host"], port_key(vendor, item["port"]), item["mac_compact"], item["vlan"])
        if item["source"].startswith("show fdb") and tk in used_keys:
            continue
        ik = (item["host"], port_key(vendor, item["port"]), item["mac_compact"], item["source"], item["entry_type"])
        if ik not in seen_info:
            seen_info.add(ik)
            dedup_info.append(item)

    tails = list(tail_map.values())
    all_viols = list(bh_map.values()) + viol_list
    return tails, all_viols, dedup_info



def apply_conflict_filter(tails, violations, info, top_rows_count=0, top_has_bh=False):
    """Оставляет строки мусора только при реальном конфликте/blackhole/срабатывании охраны,
    либо когда верхняя таблица Port Shield вообще ничего не нашла.
    """
    # Убрать из tails точные дубли (host, port), которые уже есть в violations
    viol_ports = {(v.get("host"), port_key(v.get("vendor", "cisco"), v.get("port", ""))) for v in violations if v.get("port") and v.get("port") != "—"}
    clean_tails = [
        t for t in tails
        if (t.get("host"), port_key(t.get("vendor", "cisco"), t.get("port", ""))) not in viol_ports
    ]
    tail_ports = {(t.get("host"), port_key(t.get("vendor", "cisco"), t.get("port", ""))) for t in clean_tails}
    has_viol = bool(violations)
    has_bh = bool(top_has_bh) or any(
        r.get("has_blackhole") or r.get("entry_type") == "blackhole"
        for r in (clean_tails + violations)
    )
    multi_sticky = len(tail_ports) >= 2
    conflict = has_viol or has_bh or multi_sticky

    if not conflict:
        if int(top_rows_count or 0) > 0:
            # Верхняя таблица уже нашла рабочий порт без blackhole и нарушений — не дублировать его как «мусор»
            moved = list(info)
            for t in clean_tails:
                c = dict(t)
                c.pop("action_token", None)
                c["note"] = "Текущий рабочий порт (нарушений и blackhole нет)"
                moved.append(c)
            return [], [], moved, False
        # Верхняя таблица пуста (например, старый поиск не достучался) — показать найденное аккуратно
        for t in clean_tails:
            t["status_text"] = "НАЙДЕН · " + str(t.get("entry_type") or "sticky").upper()
            t["role"] = "old_garbage"
        return clean_tails, [], info, False

    # Реальный конфликт: аккуратная маркировка порядка 1 -> 2
    for t in clean_tails:
        if t.get("has_blackhole") or t.get("entry_type") == "blackhole":
            t["status_text"] = "1 · СТАРЫЙ · BLACKHOLE"
        else:
            t["status_text"] = "1 · СТАРЫЙ · МУСОР"
        t["role"] = "old_garbage"
    for v in violations:
        if clean_tails:
            v["status_text"] = "2 · НОВЫЙ · BLACKHOLE" if v.get("entry_type") == "blackhole" else "2 · НОВЫЙ · PORT SECURITY"
        else:
            v["status_text"] = "BLACKHOLE · PORT SECURITY" if v.get("entry_type") == "blackhole" else "PORT SECURITY"
        v["role"] = "new_security"
    return clean_tails, violations, info, True

EMBED_STYLE = r"""<style id="ps-scout-embed-style-v3">
html body #ps-scout-embed-v3{
  width:min(1380px, calc(100% - 32px));
  margin:22px auto 48px;
  color:#f4f9ff;
  font-family:Inter,Segoe UI,Arial,sans-serif;
  position:relative;
  z-index:2;
}
html body #ps-scout-embed-v3 *{box-sizing:border-box}
html body #ps-scout-embed-v3 .pse-bar{
  display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;
  margin:0 0 10px 4px;
}
html body #ps-scout-embed-v3 .pse-bar-left{
  display:flex;flex-wrap:wrap;align-items:center;gap:10px;
}
html body #ps-scout-embed-v3 .pse-heading{
  font-size:15px;font-weight:700;letter-spacing:.7px;text-transform:uppercase;
  color:#fff;text-shadow:0 0 12px rgba(255,255,255,.55);
}
html body #ps-scout-embed-v3 .pse-pill{
  display:inline-flex;align-items:center;gap:6px;padding:4px 12px;border-radius:999px;
  background:rgba(12,38,68,.52)!important;border:1px solid rgba(190,224,255,.45)!important;
  backdrop-filter:blur(10px);color:#eef7ff!important;font-size:12px;font-weight:600;
  text-shadow:0 0 8px rgba(255,255,255,.28);
}
html body #ps-scout-embed-v3 .pse-pill.spin::before{
  content:"";width:10px;height:10px;border-radius:50%;
  border:2px solid rgba(255,255,255,.35);border-top-color:#fff;
  animation:pse-rot .8s linear infinite;
}
@keyframes pse-rot{to{transform:rotate(360deg)}}
html body #ps-scout-embed-v3 .pse-bar-right{
  display:flex;align-items:center;gap:8px;flex-wrap:wrap;
}
html body #ps-scout-embed-v3 .pse-gear{
  height:32px;min-width:32px;padding:0 9px;border-radius:999px;cursor:pointer;
  background:rgba(12,36,64,.45)!important;border:1px solid rgba(195,228,255,.48)!important;
  color:#eaf5ff!important;font-size:13px;backdrop-filter:blur(10px);
}
html body #ps-scout-embed-v3 .pse-gear:hover{border-color:#fff!important}
html body #ps-scout-embed-v3 .pse-settings{
  display:none;flex-wrap:wrap;align-items:end;gap:12px;margin:0 0 12px;padding:12px 16px;
  border-radius:14px;background:rgba(10,30,54,.58)!important;backdrop-filter:blur(12px);
  border:1px solid rgba(195,228,255,.42)!important;
}
html body #ps-scout-embed-v3 .pse-settings.open{display:flex}
html body #ps-scout-embed-v3 .pse-field{display:flex;flex-direction:column;gap:4px}
html body #ps-scout-embed-v3 .pse-field label{font-size:11px;color:#d6e9ff}
html body #ps-scout-embed-v3 .pse-settings select,
html body #ps-scout-embed-v3 .pse-settings input{
  height:32px;padding:0 9px;border-radius:8px;
  background:rgba(6,22,42,.72)!important;border:1px solid rgba(195,228,255,.42)!important;
  color:#fff!important;font-size:12px;outline:none;
}
html body #ps-scout-embed-v3 .pse-glass{
  border-radius:18px;
  background:rgba(10,32,58,.36)!important;
  backdrop-filter:blur(14px);
  -webkit-backdrop-filter:blur(14px);
  border:1.5px solid rgba(205,233,255,.68)!important;
  box-shadow:0 0 22px rgba(120,195,255,.22), inset 0 1px 0 rgba(255,255,255,.28)!important;
  overflow:hidden;
}
html body #ps-scout-embed-v3 .pse-wrap{overflow-x:auto}
html body #ps-scout-embed-v3 table,
html body #ps-scout-embed-v3 thead,
html body #ps-scout-embed-v3 tbody,
html body #ps-scout-embed-v3 tr,
html body #ps-scout-embed-v3 th,
html body #ps-scout-embed-v3 td{
  background:transparent!important;
  background-color:transparent!important;
  background-image:none!important;
  box-shadow:none!important;
}
html body #ps-scout-embed-v3 table{
  width:100%!important;border-collapse:collapse!important;margin:0!important;
}
html body #ps-scout-embed-v3 thead tr{
  border-bottom:1.5px solid rgba(205,233,255,.45)!important;
  background:rgba(255,255,255,.06)!important;
}
html body #ps-scout-embed-v3 th{
  padding:14px 12px!important;
  text-align:center!important;
  font-size:12px!important;font-weight:700!important;letter-spacing:.7px!important;
  text-transform:uppercase!important;color:#fff!important;
  text-shadow:0 0 9px rgba(255,255,255,.42)!important;
  border:none!important;white-space:nowrap!important;
}
html body #ps-scout-embed-v3 tbody tr{
  border-bottom:1px solid rgba(190,224,255,.28)!important;
}
html body #ps-scout-embed-v3 tbody tr:last-child{border-bottom:none!important}
html body #ps-scout-embed-v3 tbody tr.pse-row-old{
  background:linear-gradient(90deg,rgba(255,186,66,.12),rgba(10,32,58,.08) 45%,rgba(255,186,66,.06))!important;
}
html body #ps-scout-embed-v3 tbody tr.pse-row-new{
  background:linear-gradient(90deg,rgba(82,216,255,.14),rgba(10,32,58,.08) 45%,rgba(66,232,168,.09))!important;
}
html body #ps-scout-embed-v3 td{
  padding:15px 12px!important;
  text-align:center!important;vertical-align:middle!important;
  color:#fff!important;font-size:14px!important;font-weight:600!important;
  text-shadow:0 0 8px rgba(255,255,255,.26)!important;
  border:none!important;
}
html body #ps-scout-embed-v3 .pse-sw-name{font-size:14px;font-weight:700;color:#fff}
html body #ps-scout-embed-v3 .pse-role{
  display:inline-block;margin-top:5px;padding:2px 9px;border-radius:999px;
  font-size:10px;font-weight:800;letter-spacing:.6px;text-transform:uppercase;
}
html body #ps-scout-embed-v3 .pse-role-old{
  color:#ffe3a3;background:rgba(255,168,38,.22);border:1px solid rgba(255,204,102,.72);
  text-shadow:0 0 8px rgba(255,190,80,.45);
}
html body #ps-scout-embed-v3 .pse-role-new{
  color:#d9f8ff;background:rgba(56,205,255,.22);border:1px solid rgba(145,232,255,.78);
  text-shadow:0 0 8px rgba(100,220,255,.5);
}
html body #ps-scout-embed-v3 .pse-dev-line{
  font-family:ui-monospace,SFMono-Regular,Consolas,monospace;
  font-size:13px;line-height:1.5;color:#fff;white-space:nowrap;
  text-shadow:0 0 7px rgba(255,255,255,.25);
}
html body #ps-scout-embed-v3 .pse-meta{
  margin-top:3px;font-size:11px;font-weight:500;color:#d6ecff;opacity:.9;
}
html body #ps-scout-embed-v3 .pse-bh-no{color:#eaf5ff;font-weight:700}
html body #ps-scout-embed-v3 .pse-bh-yes{
  display:inline-block;padding:3px 10px;border-radius:999px;
  color:#ffd4d8;background:rgba(255,74,94,.28);border:1px solid rgba(255,140,154,.75);
}
html body #ps-scout-embed-v3 .pse-vlan-in{
  width:68px;height:28px;margin-top:4px;padding:0 6px;border-radius:8px;text-align:center;
  background:rgba(6,22,42,.72);border:1px solid rgba(205,233,255,.65);color:#fff;font-size:12px;
}
html body #ps-scout-embed-v3 .pse-btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  min-width:128px;height:36px;padding:0 18px;border-radius:999px;cursor:pointer;
  background:linear-gradient(180deg,rgba(88,162,235,.58),rgba(42,102,170,.68))!important;
  border:1.5px solid rgba(220,242,255,.92)!important;
  color:#fff!important;font-size:14px!important;font-weight:700!important;
  text-shadow:0 0 8px rgba(255,255,255,.45)!important;
  box-shadow:0 0 16px rgba(105,195,255,.35), inset 0 1px 0 rgba(255,255,255,.4)!important;
  backdrop-filter:blur(8px);transition:.15s;white-space:nowrap;
}
html body #ps-scout-embed-v3 .pse-btn:hover:not(:disabled){
  filter:brightness(1.16);
  box-shadow:0 0 22px rgba(145,220,255,.55), inset 0 1px 0 rgba(255,255,255,.55)!important;
}
html body #ps-scout-embed-v3 .pse-btn:disabled{opacity:.48;cursor:not-allowed}
html body #ps-scout-embed-v3 .pse-btn-seq{
  min-width:170px;height:34px;font-size:13px!important;padding:0 16px;
  background:linear-gradient(180deg,rgba(56,192,186,.56),rgba(28,112,158,.72))!important;
}
html body #ps-scout-embed-v3 .pse-progress{
  display:none;margin-top:10px;padding:11px 15px;border-radius:14px;
  background:rgba(10,32,58,.46)!important;backdrop-filter:blur(12px);
  border:1px solid rgba(195,228,255,.48)!important;color:#eef7ff;font-size:12px;
}
html body #ps-scout-embed-v3 .pse-progress.open{display:block}
html body #ps-scout-embed-v3 .pse-steps{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:6px}
html body #ps-scout-embed-v3 .pse-st{
  padding:3px 9px;border-radius:999px;font-size:11px;font-weight:600;
  border:1px solid rgba(195,228,255,.35);color:#cfe6ff;background:rgba(8,24,44,.45);
}
html body #ps-scout-embed-v3 .pse-st.run{border-color:#fff;color:#fff;box-shadow:0 0 12px rgba(125,220,255,.5)}
html body #ps-scout-embed-v3 .pse-st.ok{border-color:rgba(98,240,180,.8);color:#c2ffe3}
html body #ps-scout-embed-v3 .pse-st.warn{border-color:rgba(255,204,102,.85);color:#ffe7b2}
html body #ps-scout-embed-v3 .pse-st.err{border-color:rgba(255,120,136,.85);color:#ffc9d0}
html body #ps-scout-embed-v3 .pse-log{
  white-space:pre-wrap;word-break:break-word;max-height:130px;overflow:auto;
  font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;color:#e3f1ff;
}
html body #ps-scout-embed-v3 .pse-pbar-ctrls{display:flex;gap:8px;margin-top:8px}
html body #ps-scout-embed-v3 .pse-more{
  margin-top:10px;padding:6px 12px;border-radius:12px;
  background:rgba(10,30,54,.28);border:1px solid rgba(195,228,255,.28);
  backdrop-filter:blur(8px);font-size:12px;color:#dceeff;
}
html body #ps-scout-embed-v3 .pse-more>summary{cursor:pointer;font-weight:600;padding:4px 0}
html body #ps-scout-embed-v3 .pse-err-box{
  display:none;margin-top:10px;padding:10px 14px;border-radius:12px;
  background:rgba(110,20,36,.5);border:1px solid rgba(255,140,154,.65);color:#ffe0e4;font-size:13px;
}
html body #ps-scout-embed-v3 .pse-err-box.open{display:block}
html body #ps-scout-embed-v3 .pse-raw{
  font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;
  color:#cce4ff;opacity:.85;margin-top:3px;word-break:break-word;
}
#pse-modal-bg{
  position:fixed;inset:0;background:rgba(4,12,24,.68);backdrop-filter:blur(6px);
  display:none;align-items:center;justify-content:center;z-index:20000;padding:16px;
}
#pse-modal-bg.open{display:flex}
#pse-modal{
  max-width:520px;width:100%;border-radius:18px;padding:20px 22px;color:#fff;
  background:rgba(12,34,62,.92);border:1.5px solid rgba(205,233,255,.72);
  box-shadow:0 18px 60px rgba(0,0,0,.62), 0 0 24px rgba(120,195,255,.25);
  font-family:Inter,Segoe UI,Arial,sans-serif;
}
#pse-modal h3{margin:0 0 10px;font-size:17px;color:#fff;text-shadow:0 0 10px rgba(255,255,255,.35)}
#pse-modal .pse-mbody{font-size:13px;line-height:1.55;color:#e6f2ff}
#pse-modal .pse-mfoot{display:flex;justify-content:flex-end;gap:10px;margin-top:16px}
#pse-modal button{
  height:36px;padding:0 18px;border-radius:999px;font-size:13px;font-weight:700;cursor:pointer;color:#fff;
}
#pse-modal-cancel{background:rgba(16,42,72,.75);border:1px solid rgba(195,228,255,.45)}
#pse-modal-ok{
  background:linear-gradient(180deg,rgba(88,162,235,.72),rgba(42,102,170,.85));
  border:1.5px solid rgba(220,242,255,.92);
}
</style>"""

EMBED_HTML = r"""<section id="ps-scout-embed-v3" data-site="{{ site|default('', true)|e }}" data-mac="{{ mac|default('', true)|e }}" data-searched="{{ '1' if (searched and not error and mac) else '0' }}" data-top-rows="{{ (rows|default([], true))|length }}" data-top-viols="{{ (violation_rows|default([], true))|length + (huawei_violation_rows|default([], true))|length }}">
  <div class="pse-bar">
    <div class="pse-bar-left">
      <span id="pse-heading" class="pse-heading" style="display:none">Мусор и Port Security</span>
      <span id="pse-status-pill" class="pse-pill" style="display:none"></span>
    </div>
    <div class="pse-bar-right">
      <button type="button" id="pse-seq-btn" class="pse-btn pse-btn-seq" style="display:none">outlook end · 1 → 2</button>
      <button type="button" id="pse-manual-btn" class="pse-gear" style="display:none;padding:0 13px;font-size:12px">Проверить логи</button>
      <button type="button" id="pse-gear-btn" class="pse-gear" title="Настройки поиска и пауз">⚙</button>
    </div>
  </div>
  <div id="pse-settings" class="pse-settings">
    <div class="pse-field">
      <label for="pse-scope">Площадка</label>
      <select id="pse-scope">
        <option value="CURRENT">Текущая ({{ site|default('', true)|e }})</option>
        <option value="ALL">Все площадки</option>
      </select>
    </div>
    <div class="pse-field">
      <label for="pse-pause-hw">Пауза Huawei, с</label>
      <input id="pse-pause-hw" type="number" min="0" max="120" value="10" style="width:76px">
    </div>
    <div class="pse-field">
      <label for="pse-pause-ex">Пауза Extreme, с</label>
      <input id="pse-pause-ex" type="number" min="0" max="120" value="20" style="width:76px">
    </div>
    <div class="pse-field">
      <label for="pse-ex-mode">Extreme blackhole</label>
      <select id="pse-ex-mode">
        <option value="recover">Авто (1 проход)</option>
        <option value="phases">outlook end → пауза → Закрепить</option>
      </select>
    </div>
    <button type="button" id="pse-rescan" class="pse-btn" style="height:32px;min-width:120px;font-size:12px!important">Обновить</button>
  </div>
  <div id="pse-error" class="pse-err-box"></div>
  <div id="pse-card" class="pse-glass" style="display:none">
    <div class="pse-wrap">
      <table>
        <thead>
          <tr>
            <th>КОММУТАТОР</th>
            <th>IP</th>
            <th>ПОРТ</th>
            <th>УСТРОЙСТВА НА ПОРТУ</th>
            <th>BLACKHOLE</th>
            <th>СНЯТИЕ ПОРТ СЕКЬЮРИТИ</th>
          </tr>
        </thead>
        <tbody id="pse-tbody"></tbody>
      </table>
    </div>
  </div>
  <div id="pse-progress" class="pse-progress"></div>
  <details id="pse-more" class="pse-more" style="display:none">
    <summary>Справка и не ответившие (<span id="pse-more-cnt">0</span>)</summary>
    <div id="pse-more-body" style="margin-top:8px"></div>
  </details>
</section>
<div id="pse-modal-bg">
  <div id="pse-modal">
    <h3 id="pse-modal-title">Подтвердить</h3>
    <div id="pse-modal-body" class="pse-mbody"></div>
    <div class="pse-mfoot">
      <button type="button" id="pse-modal-cancel">Отмена</button>
      <button type="button" id="pse-modal-ok">Запустить</button>
    </div>
  </div>
</div>"""

EMBED_SCRIPT = r"""<script id="ps-scout-embed-script-v3">
(function () {
  'use strict';
  var root = document.getElementById('ps-scout-embed-v3');
  if (!root) return;
  var byId = function (id) { return document.getElementById(id); };
  var esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
    });
  };
  var HDR = {'Content-Type':'application/json', 'X-Scout-Request':'1'};
  var endpoint = location.pathname || '/';
  var lastActionRows = [];

  function syncWidth() {
    try {
      var tables = document.querySelectorAll('table');
      for (var i = 0; i < tables.length; i++) {
        var t = tables[i];
        if (root.contains(t)) continue;
        var rect = t.getBoundingClientRect();
        if (rect.width > 500) {
          root.style.width = Math.round(rect.width) + 'px';
          break;
        }
      }
    } catch (e) {}
  }

  function getTopHosts() {
    var out = [];
    try {
      var tables = document.querySelectorAll('table');
      for (var i = 0; i < tables.length; i++) {
        var t = tables[i];
        if (root.contains(t)) continue;
        var txt = t.textContent || '';
        var m = txt.match(/(?:\d{1,3}\.){3}\d{1,3}/g) || [];
        for (var j = 0; j < m.length; j++) {
          if (out.indexOf(m[j]) < 0) out.push(m[j]);
        }
      }
    } catch (e) {}
    return out;
  }

  function confirmModal(title, html) {
    return new Promise(function (resolve) {
      byId('pse-modal-title').textContent = title;
      byId('pse-modal-body').innerHTML = html;
      byId('pse-modal-bg').classList.add('open');
      function done(v) {
        byId('pse-modal-bg').classList.remove('open');
        byId('pse-modal-ok').onclick = null;
        byId('pse-modal-cancel').onclick = null;
        resolve(v);
      }
      byId('pse-modal-ok').onclick = function () { done(true); };
      byId('pse-modal-cancel').onclick = function () { done(false); };
    });
  }

  function waitPause(sec, hostNode, onTick) {
    if (!sec || sec <= 0) return Promise.resolve('ok');
    return new Promise(function (resolve) {
      var left = Math.round(sec);
      var ctrls = document.createElement('div');
      ctrls.className = 'pse-pbar-ctrls';
      var bSkip = document.createElement('button');
      bSkip.type = 'button'; bSkip.className = 'pse-gear'; bSkip.textContent = 'Продолжить сразу';
      var bStop = document.createElement('button');
      bStop.type = 'button'; bStop.className = 'pse-gear'; bStop.textContent = 'Остановить';
      ctrls.appendChild(bSkip); ctrls.appendChild(bStop);
      hostNode.appendChild(ctrls);
      var timer = null;
      function finish(res) {
        if (timer) clearInterval(timer);
        ctrls.remove();
        resolve(res);
      }
      bSkip.onclick = function () { finish('ok'); };
      bStop.onclick = function () { finish('stopped'); };
      onTick(left);
      timer = setInterval(function () {
        left -= 1;
        if (left <= 0) finish('ok');
        else onTick(left);
      }, 1000);
    });
  }

  function stepsForItem(item) {
    var exMode = byId('pse-ex-mode').value || 'recover';
    var hwPause = Math.max(0, Math.min(120, parseInt(byId('pse-pause-hw').value || '10', 10) || 0));
    var exPause = Math.max(0, Math.min(120, parseInt(byId('pse-pause-ex').value || '20', 10) || 0));
    var p = item.action_plan;
    var tag = item.switch + ' ' + item.port;
    if (p === 'cisco_one_button') {
      return [
        {item:item, label:tag + ': проверка', action_id:'cisco_portsec', precheck:true},
        {item:item, label:tag + ': outlook end', action_id:'cisco_portsec', precheck:false}
      ];
    }
    if (p === 'huawei_phase_auto') {
      var hw = [
        {item:item, label:tag + ': проверка 1', action_id:'huawei_phase1', precheck:true},
        {item:item, label:tag + ': outlook end', action_id:'huawei_phase1', precheck:false}
      ];
      if (hwPause > 0) hw.push({label:'Пауза ' + hwPause + 'с', pause_sec:hwPause, item:item});
      hw.push({item:item, label:tag + ': проверка 2', action_id:'huawei_phase2', precheck:true});
      hw.push({item:item, label:tag + ': Сохранить', action_id:'huawei_phase2', precheck:false});
      return hw;
    }
    if (p === 'extreme_blackhole_auto' && exMode === 'recover') {
      return [
        {item:item, label:tag + ': проверка', action_id:'recover_blackhole', precheck:true},
        {item:item, label:tag + ': outlook end', action_id:'recover_blackhole', precheck:false}
      ];
    }
    if (p === 'extreme_phase_auto' || (p === 'extreme_blackhole_auto' && exMode === 'phases')) {
      var ex = [
        {item:item, label:tag + ': проверка 1', action_id:'extreme_phase1', precheck:true},
        {item:item, label:tag + ': outlook end', action_id:'extreme_phase1', precheck:false}
      ];
      if (exPause > 0) ex.push({label:'Пауза ' + exPause + 'с', pause_sec:exPause, item:item});
      ex.push({item:item, label:tag + ': проверка 2', action_id:'extreme_phase2', precheck:true});
      ex.push({item:item, label:tag + ': Закрепить', action_id:'extreme_phase2', precheck:false});
      return ex;
    }
    return [];
  }

  function postAjax(payload) {
    return fetch(endpoint, {
      method:'POST', headers:HDR, body:JSON.stringify(payload)
    }).then(function (resp) {
      return resp.json().catch(function () {
        return {ok:false, error:'Некорректный ответ (HTTP ' + resp.status + ')'};
      }).then(function (data) {
        return {ok:resp.ok && !!data.ok, status:resp.status, data:data};
      });
    });
  }

  function getVlanOverride(item) {
    if (!item.needs_vlan) return '';
    var inp = item._vlanInput;
    return inp ? String(inp.value || '').trim() : '';
  }

  async function executeStepList(steps, lockButtons) {
    var box = byId('pse-progress');
    box.innerHTML = '';
    box.classList.add('open');
    var pills = document.createElement('div'); pills.className = 'pse-steps';
    var log = document.createElement('div'); log.className = 'pse-log';
    box.appendChild(pills); box.appendChild(log);
    var pEls = steps.map(function (st) {
      var sp = document.createElement('span');
      sp.className = 'pse-st'; sp.textContent = st.label;
      pills.appendChild(sp);
      return sp;
    });
    function addLog(t) {
      log.textContent += (log.textContent ? '\n' : '') + t;
      log.scrollTop = log.scrollHeight;
    }
    lockButtons.forEach(function (b) { if (b) b.disabled = true; });
    try {
      for (var i = 0; i < steps.length; i++) {
        var st = steps[i];
        pEls[i].className = 'pse-st run';
        if (st.pause_sec) {
          var pr = await waitPause(st.pause_sec, box, function (left) {
            pEls[i].textContent = 'Пауза ' + left + 'с';
          });
          if (pr === 'stopped') {
            pEls[i].className = 'pse-st warn';
            pEls[i].textContent = 'Остановлено';
            addLog('Остановлено пользователем. Можно продолжить второй шаг вручную ниже.');
            var rest = steps.slice(i + 1);
            if (rest.length) {
              var ctrls = document.createElement('div'); ctrls.className = 'pse-pbar-ctrls';
              var bCont = document.createElement('button');
              bCont.type = 'button'; bCont.className = 'pse-btn';
              bCont.textContent = (st.item && st.item.phase2_label) ? st.item.phase2_label : 'Продолжить';
              bCont.onclick = function () { executeStepList(rest, lockButtons); };
              ctrls.appendChild(bCont);
              box.appendChild(ctrls);
            }
            return;
          }
          pEls[i].className = 'pse-st ok';
          pEls[i].textContent = 'Пауза ОК';
          continue;
        }
        var ov = getVlanOverride(st.item);
        var r = await postAjax({
          scout_ajax:'exec_step',
          token:st.item.action_token,
          action_id:st.action_id,
          precheck_only:!!st.precheck,
          vlan_override:ov
        });
        if (!r.ok) {
          pEls[i].className = 'pse-st err';
          addLog('ОШИБКА «' + st.label + '»: ' + (r.data.error || ('HTTP ' + r.status)));
          if (r.data.detail) addLog(String(r.data.detail));
          lockButtons.forEach(function (b) { if (b) b.disabled = false; });
          return;
        }
        if (r.data.verify_warning) {
          pEls[i].className = 'pse-st warn';
          addLog(st.label + ': готово с предупреждением — ' + r.data.verify_warning);
        } else {
          pEls[i].className = 'pse-st ok';
          addLog(st.label + ': OK' + (r.data.message ? ' — ' + r.data.message : ''));
        }
      }
      addLog('ГОТОВО.');
    } catch (e) {
      addLog('Сбой соединения: ' + e.message);
      lockButtons.forEach(function (b) { if (b) b.disabled = false; });
    }
  }

  function validateItems(items) {
    for (var i = 0; i < items.length; i++) {
      if (items[i].needs_vlan) {
        var v = getVlanOverride(items[i]);
        if (!/^\d{1,4}$/.test(v)) {
          alert('Укажите VLAN (1–4094) для порта ' + items[i].port + ' на ' + items[i].switch);
          return false;
        }
      }
    }
    return true;
  }

  function devicesCellHtml(item) {
    var list = item.devices_on_port || [];
    var lines = list.map(function (d) {
      var vtxt = d.vlan ? ' / VLAN ' + esc(d.vlan) : '';
      var ttxt = d.type ? ' / ' + esc(d.type) : '';
      return '<div class="pse-dev-line">' + esc(d.mac) + vtxt + ttxt + '</div>';
    });
    if (!lines.length && item.mac) {
      lines.push('<div class="pse-dev-line">' + esc(item.mac) + (item.vlan ? ' / VLAN ' + esc(item.vlan) : '') + '</div>');
    }
    var meta = [];
    if (item.event_count && item.event_count > 1) meta.push('событий: ' + esc(item.event_count));
    if (item.last_seen) meta.push(esc(item.last_seen));
    if (item.note) meta.push(esc(item.note));
    if (meta.length) lines.push('<div class="pse-meta">' + meta.join(' · ') + '</div>');
    if (item.needs_vlan) {
      lines.push('<input class="pse-vlan-in" placeholder="VLAN" inputmode="numeric">');
    }
    return lines.join('');
  }

  function renderMainTable(tails, violations) {
    var tbody = byId('pse-tbody');
    tbody.innerHTML = '';
    lastActionRows = [];
    var combined = [];
    (tails || []).forEach(function (r) { combined.push({row:r, kind:'old'}); });
    (violations || []).forEach(function (r) { combined.push({row:r, kind:'new'}); });

    var seqBtn = byId('pse-seq-btn');
    if (!combined.length) {
      byId('pse-card').style.display = 'none';
      seqBtn.style.display = 'none';
      return;
    }

    var allBtns = [];
    combined.forEach(function (entry) {
      var item = entry.row;
      var isOld = (entry.kind === 'old');
      var tr = document.createElement('tr');
      tr.className = isOld ? 'pse-row-old' : 'pse-row-new';
      var roleCls = isOld ? 'pse-role pse-role-old' : 'pse-role pse-role-new';
      var roleTxt = esc(item.status_text || (isOld ? 'СТАРЫЙ · МУСОР' : 'НОВЫЙ · ОХРАНА'));
      var bhHtml = item.has_blackhole ? '<span class="pse-bh-yes">Да</span>' : '<span class="pse-bh-no">Нет</span>';

      tr.innerHTML =
        '<td><div class="pse-sw-name">' + esc(item.switch) + '</div><div class="' + roleCls + '">' + roleTxt + '</div></td>'
        + '<td>' + esc(item.host) + '</td>'
        + '<td>' + esc(item.port) + '</td>'
        + '<td>' + devicesCellHtml(item) + '</td>'
        + '<td>' + bhHtml + '</td>'
        + '<td></td>';

      item._vlanInput = tr.querySelector('.pse-vlan-in');
      var tdBtn = tr.querySelector('td:last-child');
      if (item.action_token && !item.no_auto_button) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'pse-btn';
        btn.textContent = item.action_label || 'outlook end';
        allBtns.push(btn);
        lastActionRows.push(item);
        btn.onclick = async function () {
          if (!validateItems([item])) return;
          var steps = stepsForItem(item);
          if (!steps.length) return;
          var warn = (item.vendor === 'cisco' || item.vendor === 'huawei')
            ? '<br><span style="color:#ffe3a3">Очищаются все sticky-записи на этом порту.</span>' : '';
          var ok = await confirmModal(
            (isOld ? '1. Старый порт (мусор)' : '2. Новый порт (охрана)') + ' — ' + item.switch,
            '<b>' + esc(item.switch) + '</b> (' + esc(item.host) + ') · Порт <b>' + esc(item.port) + '</b><br>'
            + 'Последовательность: ' + esc(steps.map(function (s) { return s.label; }).join(' → ')) + warn
          );
          if (!ok) return;
          executeStepList(steps, [btn, seqBtn]);
        };
        tdBtn.appendChild(btn);
      } else {
        tdBtn.innerHTML = '<span style="font-size:12px;opacity:.75">Вручную</span>';
      }
      tbody.appendChild(tr);
    });

    if (lastActionRows.length >= 2) {
      seqBtn.style.display = 'inline-flex';
      seqBtn.textContent = 'outlook end · 1 → 2';
      seqBtn.onclick = async function () {
        if (!validateItems(lastActionRows)) return;
        var fullSteps = [];
        lastActionRows.forEach(function (it, idx) {
          if (idx > 0) fullSteps.push({label:'Пауза 3с', pause_sec:3, item:it});
          stepsForItem(it).forEach(function (s) { fullSteps.push(s); });
        });
        var desc = lastActionRows.map(function (it, idx) {
          return (idx + 1) + '. ' + esc(it.switch) + ' · <b>' + esc(it.port) + '</b> (' + (it.role === 'old_garbage' ? 'мусор' : 'охрана') + ')';
        }).join('<br>');
        var ok = await confirmModal(
          'Очистить мусор и снять охрану (1 → 2)',
          desc + '<br><br><span style="color:#ffe3a3">Все паузы и проверки сработают автоматически по очереди.</span>'
        );
        if (!ok) return;
        executeStepList(fullSteps, allBtns.concat([seqBtn]));
      };
    } else {
      seqBtn.style.display = 'none';
    }
    byId('pse-card').style.display = 'block';
    syncWidth();
  }

  function renderMore(infoRows, failedRows) {
    var total = (infoRows || []).length + (failedRows || []).length;
    var det = byId('pse-more');
    if (!total) {
      det.style.display = 'none';
      return;
    }
    det.style.display = 'block';
    byId('pse-more-cnt').textContent = String(total);
    var box = byId('pse-more-body');
    box.innerHTML = '';
    (infoRows || []).forEach(function (r) {
      var d = document.createElement('div');
      d.style.cssText = 'padding:5px 0;border-bottom:1px solid rgba(195,228,255,.16)';
      d.innerHTML = '<b>' + esc(r.switch) + '</b> (' + esc(r.host) + ') · ' + esc(r.port) + ' · ' + esc(r.mac)
        + (r.note ? ' — ' + esc(r.note) : '') + '<div class="pse-raw">' + esc(r.raw) + '</div>';
      box.appendChild(d);
    });
    (failedRows || []).forEach(function (r) {
      var d = document.createElement('div');
      d.style.cssText = 'padding:5px 0;border-bottom:1px solid rgba(195,228,255,.16);color:' + (r.ok ? '#ffe7b2' : '#ffc9d0');
      d.textContent = r.switch + ' (' + r.host + '): ' + (r.error || (r.warnings || []).join('; '));
      box.appendChild(d);
    });
  }

  function detectTopBlackhole() {
    try {
      if (document.querySelector('button[data-action="remove_blackhole"],button[data-action="recover_blackhole"]')) {
        return true;
      }
      var tables = document.querySelectorAll('table');
      for (var i = 0; i < tables.length; i++) {
        var t = tables[i];
        if (root.contains(t)) continue;
        var ths = Array.prototype.map.call(t.querySelectorAll('thead th'), function (x) {
          return (x.textContent || '').trim().toUpperCase();
        });
        var bhIdx = -1;
        for (var k = 0; k < ths.length; k++) {
          if (ths[k].indexOf('BLACKHOLE') >= 0) { bhIdx = k; break; }
        }
        if (bhIdx < 0) continue;
        var trs = t.querySelectorAll('tbody tr');
        for (var r = 0; r < trs.length; r++) {
          var tds = trs[r].querySelectorAll('td');
          if (tds.length > bhIdx) {
            var val = (tds[bhIdx].textContent || '').trim().toUpperCase();
            if (val && val !== 'НЕТ' && val !== 'NO' && val !== '—' && val !== '-') {
              return true;
            }
          }
        }
      }
    } catch (e) {}
    return false;
  }

  async function runScan() {
    syncWidth();
    var siteInput = document.querySelector('select[name="site"]');
    var macInput = document.querySelector('input[name="mac"]');
    var site = (byId('pse-scope').value === 'ALL') ? 'ALL' : (root.getAttribute('data-site') || (siteInput ? siteInput.value : '') || 'DM');
    var mac = root.getAttribute('data-mac') || (macInput ? macInput.value : '') || '';
    var pill = byId('pse-status-pill');
    var errBox = byId('pse-error');
    var heading = byId('pse-heading');
    if (!mac.trim()) return;

    var topRowsCount = parseInt(root.getAttribute('data-top-rows') || '0', 10) || 0;
    var topHasBh = detectTopBlackhole();

    heading.style.display = 'inline';
    errBox.classList.remove('open');
    pill.style.display = 'inline-flex';
    pill.className = 'pse-pill spin';
    pill.textContent = 'Ищу старый стик и Port Security (' + site + ')...';
    byId('pse-progress').classList.remove('open');

    try {
      var r = await postAjax({
        scout_ajax:'scan',
        site:site,
        mac:mac.trim(),
        priority_hosts:getTopHosts(),
        top_rows_count:topRowsCount,
        top_has_bh:topHasBh
      });
      if (!r.ok) {
        pill.style.display = 'none';
        errBox.textContent = r.data.error || ('Ошибка поиска: HTTP ' + r.status);
        errBox.classList.add('open');
        return;
      }
      var d = r.data;
      var tails = d.tails || [];
      var viols = d.violations || [];
      var s = d.summary || {};
      pill.className = 'pse-pill';
      if (tails.length || viols.length) {
        pill.textContent = 'Мусор: ' + tails.length + ' · Port Security: ' + viols.length + ' · ' + s.elapsed_sec + 'с';
      } else {
        pill.textContent = 'Мусора и срабатываний Port Security не найдено (' + s.elapsed_sec + 'с)';
      }
      renderMainTable(tails, viols);
      renderMore(d.info || [], d.failed || []);
    } catch (e) {
      pill.style.display = 'none';
      errBox.textContent = 'Сбой запроса: ' + e.message;
      errBox.classList.add('open');
    }
  }

  byId('pse-gear-btn').onclick = function () { byId('pse-settings').classList.toggle('open'); };
  byId('pse-rescan').onclick = function () { byId('pse-settings').classList.remove('open'); runScan(); };
  byId('pse-manual-btn').onclick = function () {
    byId('pse-manual-btn').style.display = 'none';
    runScan();
  };
  byId('pse-scope').onchange = function () {
    if (root.getAttribute('data-mac') || (document.querySelector('input[name="mac"]') || {}).value) runScan();
  };
  window.addEventListener('resize', syncWidth);
  syncWidth();

  if (root.getAttribute('data-searched') === '1') {
    var topRows = parseInt(root.getAttribute('data-top-rows') || '0', 10) || 0;
    var topViols = parseInt(root.getAttribute('data-top-viols') || '0', 10) || 0;
    var hasBh = detectTopBlackhole();
    if (hasBh || topRows === 0 || topViols > 0) {
      setTimeout(runScan, 150);
    } else {
      // BLACKHOLE: Нет и порт найден — не запускаем лишний поиск мусора
      byId('pse-manual-btn').style.display = 'inline-flex';
    }
  } else {
    root.style.display = 'none';
  }
}());
</script>"""


def decorate_portshield_page(page):
    if not isinstance(page, str):
        return page
    if MARKER_ID in page:
        return page
    if len(re.findall(r"</head\s*>", page, re.I)) != 1 or len(re.findall(r"</body\s*>", page, re.I)) != 1:
        raise ValueError("PORTSHIELD_SCOUT: unexpected HTML structure")
    out = re.sub(r"</head\s*>", lambda m: EMBED_STYLE + "\n" + m.group(0), page, count=1, flags=re.I)
    out = re.sub(
        r"</body\s*>",
        lambda m: EMBED_HTML + "\n" + EMBED_SCRIPT + "\n" + m.group(0),
        out,
        count=1,
        flags=re.I,
    )
    return out


def install_portshield_scout(
    app,
    root,
    devices_file,
    load_password,
    read_yaml,
    no_cache=None,
    safe_write_audit=None,
    port_is_explicitly_protected=None,
    invalidate_cache=None,
):
    root_path = Path(root)
    runtime_dir = root_path / "runtime"
    scripts_dir = root_path / "ansible" / "scripts"
    locks_dir = runtime_dir / "ps-scout-locks"
    secret_file = runtime_dir / "ps_scout_token.key"
    kh_dir = runtime_dir / "sticky-write-locks"

    backend_dir = str(root_path / "backend")
    if backend_dir not in sys.path:
        sys.path.insert(0, backend_dir)
    try:
        import portsec_unified_auth as ua
    except Exception:
        ua = None
    try:
        import portsec_device_profiles as dp
    except Exception:
        dp = None

    adapters = {
        "cisco_portsec": scripts_dir / "cisco_one_button_execute.py",
        "huawei_phase1": scripts_dir / "huawei_phase_execute.py",
        "huawei_phase2": scripts_dir / "huawei_phase_execute.py",
        "extreme_phase1": scripts_dir / "extreme_phase_execute.py",
        "extreme_phase2": scripts_dir / "extreme_phase_execute.py",
        "recover_blackhole": scripts_dir / "extreme_blackhole_recover.py",
    }

    def ensure_dirs():
        runtime_dir.mkdir(parents=True, exist_ok=True)
        locks_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(locks_dir), 0o700)
        except OSError:
            pass

    def get_serializer():
        ensure_dirs()
        if not secret_file.is_file():
            key = secrets.token_hex(32)
            fd = os.open(str(secret_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, key.encode("ascii"))
            finally:
                os.close(fd)
        raw_key = secret_file.read_text(encoding="utf-8").strip()
        return URLSafeTimedSerializer(raw_key, salt="portshield-scout-embed-v1")

    def check_csrf():
        if request.headers.get("X-Scout-Request") != "1":
            return False
        origin = request.headers.get("Origin")
        if origin:
            host = request.headers.get("X-Portsec-Host") or request.host or ""
            orig_host = origin.split("://", 1)[-1].split("/", 1)[0]
            if host and orig_host.lower() != host.lower():
                return False
        return True

    def wrap_nocache(resp):
        if no_cache is not None:
            try:
                return no_cache(resp)
            except Exception:
                pass
        resp.headers["Cache-Control"] = "no-store, max-age=0"
        return resp

    def load_sites():
        raw = read_yaml(Path(devices_file)) or {}
        return raw.get("cisco_sites") or {}

    def find_pin_file(dev):
        host = str(dev.get("host") or "").strip()
        if dp is not None and "ssh_profile_id" in dev:
            try:
                _, pin = dp.load_record(dev)
                if pin and os.path.isfile(str(pin)) and os.access(str(pin), os.R_OK):
                    return str(pin), "profile"
            except Exception:
                return None, "profile-missing"
        kh = kh_dir / (host + ".known-hosts")
        if host and kh.is_file() and os.access(str(kh), os.R_OK):
            return str(kh), "sticky-kh"
        return None, "no-pin"

    def get_candidates(dev, vault_pw):
        raw = []
        base_user = str(dev.get("user") or "").strip()
        spec = None
        if dp is not None and "ssh_profile_id" in dev:
            try:
                sp = dp.specific(dev)
                if sp is not None:
                    spec = (base_user, sp[0])
                    raw.append(("profile-specific", base_user, str(sp[0])))
            except Exception:
                pass
        if vault_pw:
            raw.append(("vault", base_user, str(vault_pw)))
        if ua is not None:
            try:
                if ua.is_configured():
                    for sid, u, p in ua.candidates_for_device(dev, specific_cred=spec):
                        raw.append((str(sid), str(u), str(p)))
            except Exception:
                pass
        out = []
        seen = set()
        for sid, u, p in raw:
            if not u or not p:
                continue
            k = (u, p)
            if k not in seen:
                seen.add(k)
                out.append((sid, u, p))
        return out

    def scan_device(dev, hx, vault_pw, timeout=18, connect_timeout=4):
        t0 = time.monotonic()
        name = str(dev.get("name") or dev.get("host") or "").strip()
        host = str(dev.get("host") or "").strip()
        vendor = norm_vendor(dev)
        pin_file, pin_src = find_pin_file(dev)
        cands = get_candidates(dev, vault_pw)
        secrets_list = [p for _, _, p in cands]

        res = {
            "switch": name, "host": host, "vendor": vendor, "pin": pin_src,
            "ok": False, "groups": {}, "port_devices": {}, "warnings": [], "error": "", "elapsed_ms": 0,
        }
        if vendor not in ("cisco", "huawei", "extreme"):
            res["error"] = "Неподдерживаемый vendor: {}".format(vendor)
            return res
        if not cands:
            res["error"] = "Нет учётных данных"
            return res

        last_err = ""
        for idx, (sid, user, pw) in enumerate(cands):
            child = None
            try:
                args = ssh_args(vendor, host, user, pin_file, connect_timeout)
                child = pexpect.spawn(
                    "/usr/bin/ssh", args,
                    encoding="utf-8", codec_errors="replace",
                    timeout=timeout,
                )
                child.delaybeforesend = 0.04
                st = child.expect(
                    [PASS_PROMPT_RE, AUTH_FAIL_RE, pexpect.EOF, pexpect.TIMEOUT],
                    timeout=max(6, connect_timeout + 3),
                )
                if st != 0:
                    tail = (child.before or "").strip()[-180:].replace("\r", " ").replace("\n", " ")
                    last_err = "[{}] SSH до пароля (state={}): {}".format(pin_src, st, tail or "нет ответа")
                    if st == 1 and idx + 1 < len(cands):
                        continue
                    break

                child.sendline(pw)
                st2 = child.expect(
                    [
                        PROMPT_RE,
                        PASS_PROMPT_RE,
                        AUTH_FAIL_RE,
                        r"(?i)\[y/n\]\s*:?",
                        pexpect.EOF,
                        pexpect.TIMEOUT,
                    ],
                    timeout=14,
                )
                if st2 in (1, 2, 4):
                    last_err = "[{}] Отказ авторизации ({}/{})".format(sid, user, vendor)
                    if idx + 1 < len(cands):
                        continue
                    break
                if st2 == 3:
                    last_err = "Интерактивный запрос [Y/N]"
                    break
                if st2 == 5:
                    last_err = "Таймаут после пароля"
                    break

                if vendor == "cisco":
                    groups, warnings, ok_cmds, port_devices = collect_cisco(child, hx, timeout)
                elif vendor == "huawei":
                    groups, warnings, ok_cmds, port_devices = collect_huawei(child, hx, timeout)
                else:
                    groups, warnings, ok_cmds, port_devices = collect_extreme(child, hx, timeout)

                try:
                    child.sendline("exit")
                    child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=1)
                except Exception:
                    pass

                if ok_cmds == 0 and warnings:
                    res["error"] = "; ".join(warnings)
                    break
                res["ok"] = True
                res["groups"] = {k: [redact_secrets(x, secrets_list) for x in v] for k, v in groups.items()}
                res["port_devices"] = port_devices
                res["warnings"] = [redact_secrets(w, secrets_list) for w in dedup(warnings)]
                last_err = ""
                break
            except Exception as exc:
                last_err = "{}: {}".format(type(exc).__name__, exc)
                break
            finally:
                if child is not None and child.isalive():
                    child.close(force=True)

        res["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
        if not res["ok"]:
            res["error"] = redact_secrets(last_err or "Неизвестная ошибка", secrets_list)
        return res

    def allowed_actions_for_plan(plan):
        if plan == "cisco_one_button":
            return ["cisco_portsec"]
        if plan == "huawei_phase_auto":
            return ["huawei_phase1", "huawei_phase2"]
        if plan == "extreme_blackhole_auto":
            return ["recover_blackhole", "extreme_phase1", "extreme_phase2"]
        if plan == "extreme_phase_auto":
            return ["extreme_phase1", "extreme_phase2"]
        return []

    def sign_row_token(ser, item, dev):
        plan = item.get("action_plan")
        if not plan or item.get("no_auto_button"):
            return ""
        allowed = allowed_actions_for_plan(plan)
        if not allowed:
            return ""
        payload = {
            "purpose": "ps_scout_embed_v1",
            "switch": str(item.get("switch") or ""),
            "host": str(item.get("host") or ""),
            "user": str(item.get("user") or ""),
            "vendor": str(item.get("vendor") or ""),
            "port": str(item.get("port") or ""),
            "mac": str(item.get("mac") or ""),
            "vlan": str(item.get("vlan") or ""),
            "entry_type": str(item.get("entry_type_exec") or item.get("entry_type") or ""),
            "needs_vlan": bool(item.get("needs_vlan", False)),
            "allowed_actions": allowed,
            "has_profile": bool("ssh_profile_id" in dev),
        }
        if any(not payload[k] for k in ("switch", "host", "user", "vendor", "port", "mac")):
            return ""
        if not payload["vlan"] and not payload["needs_vlan"]:
            return ""
        return ser.dumps(payload)

    def find_device_record(host, switch_name):
        sites = load_sites()
        for ds in sites.values():
            if not isinstance(ds, list):
                continue
            for d in ds:
                if not isinstance(d, dict):
                    continue
                if str(d.get("host") or "").strip() == host:
                    if not switch_name or str(d.get("name") or "").strip() == switch_name:
                        return d
        return None

    def make_exec_env(dev, host):
        env = os.environ.copy()
        if "ssh_profile_id" in dev:
            if dp is None:
                raise RuntimeError("Недоступен модуль portsec_device_profiles.")
            _, pin = dp.load_record(dev)
            if not pin or not os.path.isfile(str(pin)):
                raise RuntimeError("Для {} не найден pin-файл ssh_profile_id.".format(host))
            env["PORTSEC_DEVICE_PROFILE_HOST"] = str(host)
            env["PORTSEC_DEVICE_PROFILE_PIN"] = str(pin)
        return env

    def is_auth_rejection(text):
        return bool(AUTH_FAIL_TEXT_RE.search(str(text or ""))) or "не запросил пароль" in str(text or "").lower()

    def run_adapter_once(cmd, password, env):
        ensure_dirs()
        out_file = runtime_dir / "ps-scout-step-{}-{}.json".format(os.getpid(), os.urandom(4).hex())
        full_cmd = list(cmd) + ["--output", str(out_file)]
        try:
            cp = subprocess.run(
                full_cmd,
                input=str(password) + "\n",
                universal_newlines=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=STEP_TIMEOUT_SEC,
                env=env,
                check=False,
            )
            data = None
            if out_file.is_file():
                try:
                    data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
                except Exception:
                    data = None
            return cp.returncode, data, cp.stderr[-1500:], cp.stdout[-800:]
        finally:
            try:
                out_file.unlink()
            except FileNotFoundError:
                pass

    def cache_get_cred(tok_sha):
        now = time.monotonic()
        with CRED_CACHE_LOCK:
            rec = CRED_CACHE.get(tok_sha)
            if rec and rec[0] > now:
                return rec[1], rec[2]
            if rec:
                CRED_CACHE.pop(tok_sha, None)
        return None

    def cache_set_cred(tok_sha, user, pw):
        with CRED_CACHE_LOCK:
            CRED_CACHE[tok_sha] = (time.monotonic() + TOKEN_TTL_SEC, user, pw)
            if len(CRED_CACHE) > 256:
                now = time.monotonic()
                for k in list(CRED_CACHE.keys()):
                    if CRED_CACHE[k][0] <= now:
                        CRED_CACHE.pop(k, None)

    def handle_scan(body):
        site = str(body.get("site") or "").strip().upper()
        prio_hosts = {str(h).strip() for h in (body.get("priority_hosts") or []) if h}
        try:
            hx = norm_mac_query(body.get("mac"))
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        sites_data = load_sites()
        devices = []
        if site == "ALL":
            for _, ds in sites_data.items():
                if isinstance(ds, list):
                    for d in ds:
                        if isinstance(d, dict) and d.get("host"):
                            devices.append(d)
        else:
            ds = sites_data.get(site)
            if not isinstance(ds, list) or not ds:
                return jsonify({"ok": False, "error": "Площадка {} не найдена.".format(site)}), 400
            devices = [d for d in ds if isinstance(d, dict) and d.get("host")]

        # Коммутаторы из верхней таблицы проверяются первыми
        devices.sort(key=lambda d: 0 if str(d.get("host") or "").strip() in prio_hosts else 1)

        try:
            vault_pw = load_password() or ""
        except Exception:
            vault_pw = ""

        t_start = time.monotonic()
        raw_results = []
        workers = max(1, min(16, len(devices)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            fmap = {pool.submit(scan_device, d, hx, vault_pw): d for d in devices}
            for fut in as_completed(fmap):
                raw_results.append((fmap[fut], fut.result()))

        ser = get_serializer()
        tails = []
        violations = []
        info = []
        failed = []
        skipped = 0
        partial = 0

        for dev, r in sorted(raw_results, key=lambda pair: (pair[1]["switch"], pair[1]["host"])):
            if not r["ok"]:
                failed.append({
                    "switch": r["switch"], "host": r["host"], "vendor": r["vendor"],
                    "ok": False, "error": r["error"],
                })
                continue
            if r["warnings"]:
                partial += 1
                failed.append({
                    "switch": r["switch"], "host": r["host"], "vendor": r["vendor"],
                    "ok": True, "warnings": r["warnings"],
                })
            if not r["groups"]:
                skipped += 1
                continue
            v = r["vendor"]
            if v == "cisco":
                t_rows, v_rows, i_rows = parse_cisco_findings(dev, r["groups"], hx, port_is_explicitly_protected, r.get("port_devices"))
            elif v == "huawei":
                t_rows, v_rows, i_rows = parse_huawei_findings(dev, r["groups"], hx, port_is_explicitly_protected, r.get("port_devices"))
            else:
                t_rows, v_rows, i_rows = parse_extreme_findings(dev, r["groups"], hx, port_is_explicitly_protected, r.get("port_devices"))

            for item in t_rows:
                item["action_token"] = sign_row_token(ser, item, dev)
                tails.append(item)
            for item in v_rows:
                item["action_token"] = sign_row_token(ser, item, dev)
                violations.append(item)
            info.extend(i_rows)

        top_rows_count = int(body.get("top_rows_count") or 0)
        top_has_bh = bool(body.get("top_has_bh", False))
        tails, violations, info, has_conflict = apply_conflict_filter(
            tails, violations, info, top_rows_count=top_rows_count, top_has_bh=top_has_bh
        )
        elapsed_sec = round(time.monotonic() - t_start, 1)
        summary = {
            "site": site, "mac": hx, "total": len(devices), "skipped": skipped,
            "failed": sum(1 for x in failed if not x["ok"]), "partial": partial,
            "elapsed_sec": elapsed_sec, "has_conflict": has_conflict,
        }
        return wrap_nocache(jsonify({
            "ok": True, "summary": summary, "tails": tails,
            "violations": violations, "info": info, "failed": failed,
        }))

    def handle_exec_step(body):
        token = str(body.get("token") or "").strip()
        action_id = str(body.get("action_id") or "").strip().lower()
        precheck_only = bool(body.get("precheck_only", False))
        vlan_override = str(body.get("vlan_override") or "").strip()

        if not token or not action_id:
            return jsonify({"ok": False, "error": "Не переданы параметры действия."}), 400
        try:
            ser = get_serializer()
            payload = ser.loads(token, max_age=TOKEN_TTL_SEC)
        except SignatureExpired:
            return jsonify({"ok": False, "error": "Срок кнопки истёк — обновите поиск."}), 400
        except BadSignature:
            return jsonify({"ok": False, "error": "Недействительная подпись кнопки."}), 400

        if payload.get("purpose") != "ps_scout_embed_v1":
            return jsonify({"ok": False, "error": "Неверный тип токена."}), 400
        if action_id not in (payload.get("allowed_actions") or []):
            return jsonify({"ok": False, "error": "Действие не разрешено для этой строки."}), 403

        adapter = adapters.get(action_id)
        if adapter is None or not adapter.is_file():
            return jsonify({"ok": False, "error": "Штатный скрипт для {} не найден.".format(action_id)}), 500

        switch = str(payload["switch"])
        host = str(payload["host"])
        vendor = str(payload["vendor"]).lower()
        port = str(payload["port"])
        mac = str(payload["mac"])
        entry_type = str(payload.get("entry_type") or "").lower()
        vlan = str(payload.get("vlan") or "")
        if payload.get("needs_vlan"):
            if not re.fullmatch(r"\d{1,4}", vlan_override) or not (1 <= int(vlan_override) <= 4094):
                return jsonify({"ok": False, "error": "Укажите VLAN (1–4094)."}), 400
            vlan = vlan_override
        if not vlan:
            return jsonify({"ok": False, "error": "Не определён VLAN."}), 400

        dev = find_device_record(host, switch)
        if dev is None:
            return jsonify({"ok": False, "error": "Коммутатор {} не найден в списке.".format(switch)}), 404
        if is_transit_port(vendor, port) or is_port_protected(dev.get("protected_ports"), vendor, port, port_is_explicitly_protected):
            return jsonify({"ok": False, "error": "Порт {} защищён или магистральный.".format(port)}), 403

        try:
            env = make_exec_env(dev, host)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        try:
            vault_pw = load_password() or ""
        except Exception:
            vault_pw = ""

        tok_sha = hashlib.sha256(token.encode("utf-8")).hexdigest()
        cached = cache_get_cred(tok_sha)
        if cached and not precheck_only:
            cands = [("cached", cached[0], cached[1])]
        else:
            cands = get_candidates(dev, vault_pw)
        if not cands:
            return jsonify({"ok": False, "error": "Нет учётных данных для {}.".format(switch)}), 400

        ensure_dirs()
        lock_key = hashlib.sha256("{}|{}".format(host, port_key(vendor, port)).encode("utf-8")).hexdigest()[:24]
        lock_path = locks_dir / (lock_key + ".lock")
        started = time.monotonic()

        with open(str(lock_path), "a+") as lock_fh:
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return jsonify({"ok": False, "error": "Порт уже занят другой операцией."}), 409

            last_err = ""
            last_detail = ""
            used_user = ""
            result = None
            rc = 1
            try:
                for idx, (_, user, pw) in enumerate(cands):
                    cmd = [
                        str(adapter),
                        "--vendor", vendor,
                        "--action", action_id,
                        "--name", switch,
                        "--host", host,
                        "--user", user,
                        "--port", port,
                        "--mac", mac,
                        "--vlan", vlan,
                        "--device-count", "0",
                    ]
                    if vendor == "cisco" and action_id == "cisco_portsec" and entry_type == "violation":
                        cmd.extend(["--entry-type", "violation"])
                    if precheck_only:
                        cmd.append("--precheck-only")
                    try:
                        rc, data, stderr_t, stdout_t = run_adapter_once(cmd, pw, env)
                    except subprocess.TimeoutExpired:
                        return jsonify({"ok": False, "error": "Таймаут шага ({}с).".format(STEP_TIMEOUT_SEC)}), 504

                    used_user = user
                    result = data if isinstance(data, dict) else None
                    err_txt = str(result.get("error") or "") if result else ""
                    combined_err = (err_txt + " " + stderr_t).strip()

                    if rc == 0 and result and result.get("ok"):
                        if precheck_only or not cached:
                            cache_set_cred(tok_sha, user, pw)
                        break

                    last_err = redact_secrets(err_txt or stderr_t or "rc={}".format(rc), [p for _, _, p in cands])
                    if result:
                        rb = result.get("rollback_result") or []
                        last_detail = "status={} changed={} saved={} postcheck={}{}".format(
                            result.get("status", "ERROR"),
                            bool(result.get("changed", False)),
                            bool(result.get("saved", False)),
                            bool(result.get("postcheck_ok", False)),
                            ("; rollback=" + " | ".join(str(x) for x in rb)) if rb else "",
                        )
                    else:
                        last_detail = "rc={} {}".format(rc, redact_secrets((stderr_t or stdout_t)[:400], [p for _, _, p in cands]))

                    if precheck_only and idx + 1 < len(cands) and is_auth_rejection(combined_err):
                        continue
                    break
            finally:
                try:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass

        elapsed_ms = int((time.monotonic() - started) * 1000)
        ok_step = bool(rc == 0 and result and result.get("ok"))
        if ok_step and not precheck_only and not result.get("completed", True):
            ok_step = False
            if not last_err:
                last_err = str(result.get("error") or "Действие не завершилось")

        if not precheck_only and invalidate_cache is not None:
            try:
                invalidate_cache()
            except Exception:
                pass

        if safe_write_audit is not None:
            try:
                safe_write_audit(
                    "ps_scout_precheck" if precheck_only else "ps_scout_execute",
                    "ok" if ok_step else "error",
                    switch_name=switch, port=port, vendor=vendor,
                    remote_addr=request.remote_addr or "",
                    details={
                        "action_id": action_id, "mac": mac, "vlan": vlan, "user": used_user,
                        "elapsed_ms": elapsed_ms, "saved": bool((result or {}).get("saved", False)),
                        "postcheck_ok": bool((result or {}).get("postcheck_ok", False)),
                        "error": "" if ok_step else last_err[:400],
                    },
                )
            except Exception:
                pass

        if not ok_step:
            return jsonify({"ok": False, "error": last_err or "Шаг завершился с ошибкой.", "detail": last_detail}), 400

        return wrap_nocache(jsonify({
            "ok": True, "action_id": action_id, "precheck_only": precheck_only,
            "status": str((result or {}).get("status") or "OK"),
            "saved": bool((result or {}).get("saved", False)),
            "postcheck_ok": bool((result or {}).get("postcheck_ok", False)),
            "verify_warning": str((result or {}).get("verify_warning") or ""),
            "message": str((result or {}).get("message") or ""),
            "elapsed_ms": elapsed_ms,
        }))

    orig_index = app.view_functions.get("index")
    if orig_index is None:
        raise RuntimeError("PORTSHIELD_SCOUT: view function 'index' not found")
    if getattr(orig_index, "_ps_scout_wrapped", False):
        return

    def wrapped_index(*args, **kwargs):
        if request.method == "POST":
            scout_cmd = ""
            body = None
            if request.is_json:
                body = request.get_json(silent=True) or {}
                scout_cmd = str(body.get("scout_ajax") or "").strip()
            elif request.form.get("scout_ajax"):
                scout_cmd = str(request.form.get("scout_ajax") or "").strip()
                body = dict(request.form)
            if scout_cmd in ("scan", "exec_step"):
                if not check_csrf():
                    return jsonify({"ok": False, "error": "Отклонён запрос без заголовка проверки."}), 403
                if scout_cmd == "scan":
                    return handle_scan(body)
                return handle_exec_step(body)
        return orig_index(*args, **kwargs)

    wrapped_index._ps_scout_wrapped = True
    wrapped_index.__name__ = orig_index.__name__
    app.view_functions["index"] = wrapped_index
