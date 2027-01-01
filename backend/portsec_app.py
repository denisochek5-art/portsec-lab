#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import fcntl
import hashlib
import json
import os
import re
import secrets
import sqlite3
import subprocess
import time
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from threading import Lock

import yaml
from flask import (
    Flask,
    jsonify,
    render_template_string,
    request,
)
from itsdangerous import BadData, URLSafeTimedSerializer

from transit_policy import classify_port_role
from action92_optimizer_v1 import (
    get_switch_results as action92_get_switch_results,
    put_switch_results as action92_put_switch_results,
    query_core_cached as action92_query_core_cached,
    invalidate_all as action92_invalidate_all,
)
# ACTIONS-92-V1: safe read-only scan caching; no timings in UI


ROOT = Path("/opt/portsec")
CISCO_ADAPTER = ROOT / "ansible/scripts/cisco_legacy_cli.py"
EXTREME_ADAPTER = ROOT / "ansible/scripts/extreme_exos_cli.py"
HUAWEI_ADAPTER = ROOT / "ansible/scripts/huawei_vrp_cli.py"
DIAGNOSTICS_ADAPTER = (
    ROOT
    / "ansible/scripts/port_diagnostics_cli.py"
)
ACTION_ADAPTER = (
    ROOT
    / "ansible/scripts/port_action_cli.py"
)
EXECUTE_ADAPTER = (
    ROOT
    / "ansible/scripts/huawei_portsec_execute.py"
)
CISCO_EXECUTE_ADAPTER = (
    ROOT
    / "ansible/scripts/cisco_portsec_execute.py"
)
EXTREME_EXECUTE_ADAPTER = (
    ROOT
    / "ansible/scripts/extreme_portsec_execute.py"
)
EXTREME_RECOVER_ADAPTER = (
    ROOT
    / "ansible/scripts/extreme_blackhole_recover.py"
)
EXTREME_PHASE_EXECUTE_ADAPTER = (
    ROOT
    / "ansible/scripts/extreme_phase_execute.py"
)
HUAWEI_PHASE_EXECUTE_ADAPTER = (
    ROOT
    / "ansible/scripts/huawei_phase_execute.py"
)
CISCO_ONE_BUTTON_EXECUTE_ADAPTER = (
    ROOT
    / "ansible/scripts/cisco_one_button_execute.py"
)
DEVICES_FILE = ROOT / "ansible/inventory/cisco_devices.yml"
CORE_DEVICES_FILE = ROOT / "ansible/inventory/core_devices.yml"
CORE_VAULT_FILE = ROOT / "ansible/vars/core_connection.yml"
NXOS_CORE_ADAPTER = ROOT / "ansible/scripts/nxos_core_lookup.py"
CISCO_IOS_CORE_ADAPTER = ROOT / "ansible/scripts/cisco_ios_core_lookup.py"
CORE_SITE_LABELS = {
    "DM": "Дмитровка",
    "ZH": "Житная",
    "NR": "Нарвская",
    "VLG": "Волгоградка",
    "CBZ": "Верхние Поля",
    "MZH": "Мажоров переулок",
}
VAULT_FILE = ROOT / "ansible/vars/cisco_connection.yml"
VAULT_PASS_FILE = ROOT / ".vault_pass"
RUNTIME = ROOT / "runtime"
AUDIT_DB = RUNTIME / "portsec_audit.sqlite3"
VERSION = "actions-60-switch-map-readonly"
# ACTIONS-60: read-only SWITCH MAP room
# ACTIONS-58: INTEL PENTIUM adds endpoint switch management IP
# ACTIONS-57: Huawei two-phase clear/save for sticky and PORTSECSTATICFLP
# ACTIONS-54: suppress acknowledged Huawei PORTSECSTATICFLP history until a newer event appears
# ACTIONS-53: suppress acknowledged Cisco violation history until a newer event appears
# ACTIONS-52: Huawei PORTSECSTATICFLP log source + PORT SECURITY action
# ACTIONS-40: normalize operator MAC once before vendor search
# ACTIONS-38: hide legacy Cisco sticky UI buttons
DIAGNOSTIC_TOKEN_MAX_AGE = 600
ACTION_EXECUTION_TOKEN_MAX_AGE = 120
DIAGNOSTIC_TOKEN_SERIALIZER = URLSafeTimedSerializer(
    secrets.token_bytes(32),
    salt="portsec-port-diagnostics",
)
AUDIT_LOCK = Lock()
CACHE_LOCK = Lock()
YAML_CACHE = {}
PASSWORD_CACHE = {
    "signature": None,
    "expires_at": 0.0,
    "value": None,
    "hits": 0,
    "misses": 0,
}

app = Flask(__name__)


# ACTIONS-16: adaptive parallel search
# ACTIONS-17: transit-aware endpoint search
# ACTIONS-18: compact transit result rows
# ACTIONS-19: keep switch polling errors out of main result table
# ACTIONS-20: Huawei port-wide sticky relearn
# ACTIONS-20B: Huawei relearn stays in system-view through verify
# ACTIONS-21: Huawei Ctrl+Z/save/post-save system-view fix
# ACTIONS-22: hide transit/trunk matches from main result table
# ACTIONS-23: separate read-only INTEL PENTIUM core MAC-to-IP room (NX-OS + C4507)
# ACTIONS-25: per-core login/password in isolated Ansible Vault
# ACTIONS-26: tolerate legacy NX-OS prompt framing with leading CR
# ACTIONS-27: INTEL PENTIUM site selector and single-site core lookup
# ACTIONS-24: NX-OS legacy ssh-rsa host key + delayed prompt login fix
# ACTIONS-28: Extreme manual PHASE 1 / PHASE 2 workflow
# ACTIONS-29: dedicated Extreme Port Security action column + compact device cell
# ACTIONS-30: hide polling error details from main UI
# ACTIONS-31: clean main result UI, hide UV control, unify operator buttons
# ACTIONS-32: Huawei manual PHASE 1 / PHASE 2 workflow
# ACTIONS-33: Huawei PHASE 2 sends Ctrl+Z then save
# ACTIONS-34: Huawei one-button sticky clear -> Ctrl+Z -> save
# ACTIONS-35: Huawei Eth alias + hide transit UI
# ACTIONS-36: remove generic ACTIONS column from main results
# ACTIONS-37: Cisco one-button find SecureSticky -> clear port sticky -> write memory
SEARCH_WORKERS_DEFAULT = 32
SEARCH_WORKERS_LIMIT = 48


def search_worker_count(device_count):
    try:
        count = max(0, int(device_count))
    except (TypeError, ValueError):
        count = 0

    if count <= 0:
        return 1

    configured = os.environ.get(
        "PORTSEC_SEARCH_WORKERS",
        str(SEARCH_WORKERS_DEFAULT),
    )

    try:
        configured = int(configured)
    except (TypeError, ValueError):
        configured = SEARCH_WORKERS_DEFAULT

    configured = max(1, min(configured, SEARCH_WORKERS_LIMIT))
    return min(configured, count)


PAGE = '\n<!doctype html>\n<html lang="ru">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>Port Security</title>\n<style>\n:root {\n    --bg: #10141c;\n    --card: #1a202a;\n    --panel: #121821;\n    --line: #303a49;\n    --muted: #aab2c0;\n    --text: #eef0f5;\n    --green: #70e0a0;\n    --cyan: #18d4c3;\n    --lime: #b8ee27;\n    --yellow: #ffd56a;\n    --red: #ff8f9c;\n}\n\n* {\n    box-sizing: border-box;\n}\n\nbody {\n    margin: 0;\n    min-height: 100vh;\n    padding: 46px 18px;\n    background:\n        radial-gradient(\n            circle at 10% 0%,\n            rgba(24, 212, 195, .09),\n            transparent 28rem\n        ),\n        var(--bg);\n    color: var(--text);\n    font-family: Arial, sans-serif;\n}\n\n.card {\n    max-width: 1420px;\n    margin: auto;\n    padding: 28px;\n    border: 1px solid var(--line);\n    border-radius: 18px;\n    background: var(--card);\n}\n\n.heading {\n    display: flex;\n    align-items: flex-start;\n    justify-content: space-between;\n    gap: 18px;\n}\n\nh1 {\n    margin: 0 0 8px;\n}\n\n.subtitle,\n.summary,\n.version {\n    color: var(--muted);\n}\n\n.version {\n    font-size: 13px;\n}\n\n.top-links {\n    display: flex;\n    gap: 8px;\n}\n\n.link-button,\nbutton {\n    display: inline-flex;\n    align-items: center;\n    justify-content: center;\n    min-height: 44px;\n    padding: 11px 18px;\n    border: 1px solid transparent;\n    border-radius: 10px;\n    color: #101418;\n    background: linear-gradient(\n        90deg,\n        var(--cyan),\n        var(--lime)\n    );\n    font-weight: bold;\n    text-decoration: none;\n    cursor: pointer;\n}\n\n.secondary {\n    border-color: #3b4555;\n    color: var(--text);\n    background: #18212d;\n}\n\n.pentium-button {\n    border-color: #2A8C87 !important;\n    color: #E8FFFF !important;\n    background: #176B68 !important;\n    box-shadow: none !important;\n}\n\n.pentium-button:hover {\n    background: #1E7A76 !important;\n}\n\n.search-form {\n    display: grid;\n    grid-template-columns: 210px minmax(260px, 1fr) auto auto;\n    gap: 10px;\n    margin-top: 24px;\n}\n\nselect,\ninput {\n    min-height: 48px;\n    padding: 12px;\n    border: 1px solid #3b4555;\n    border-radius: 10px;\n    outline: none;\n    background: var(--panel);\n    color: var(--text);\n    font-size: 16px;\n}\n\nselect:focus,\ninput:focus {\n    border-color: var(--cyan);\n}\n\n.message {\n    margin-top: 20px;\n    padding: 15px;\n    border: 1px solid #b94d5c;\n    border-radius: 10px;\n    color: #ffd8dd;\n    white-space: pre-wrap;\n}\n\n.summary {\n    margin-top: 20px;\n}\n\n.table-wrap {\n    margin-top: 16px;\n    overflow-x: auto;\n    border: 1px solid var(--line);\n    border-radius: 13px;\n}\n\ntable {\n    width: 100%;\n    border-collapse: collapse;\n}\n\nth,\ntd {\n    padding: 12px;\n    border-right: 1px solid var(--line);\n    border-bottom: 1px solid var(--line);\n    text-align: left;\n    vertical-align: top;\n}\n\nth:last-child,\ntd:last-child {\n    border-right: 0;\n}\n\ntbody tr:last-child td {\n    border-bottom: 0;\n}\n\nth {\n    background: #303a49;\n    white-space: nowrap;\n}\n\n.good {\n    color: var(--green);\n}\n\n.warn {\n    color: var(--yellow);\n}\n\n.bad {\n    color: var(--red);\n}\n\n.actions {\n    display: flex;\n    flex-wrap: wrap;\n    gap: 6px;\n}\n\n.mini {\n    min-height: 34px;\n    padding: 7px 9px;\n    font-size: 12px;\n}\n\n.diagnostics-row[hidden] {\n    display: none;\n}\n\n.diagnostics-cell {\n    padding: 0;\n    background: #121821;\n}\n\n.diagnostics-panel {\n    padding: 18px;\n}\n\n.diagnostics-head {\n    display: flex;\n    align-items: center;\n    justify-content: space-between;\n    gap: 12px;\n    margin-bottom: 14px;\n}\n\n.diagnostics-grid {\n    display: grid;\n    grid-template-columns: repeat(4, minmax(130px, 1fr));\n    gap: 9px;\n}\n\n.diagnostic-item {\n    padding: 11px;\n    border: 1px solid var(--line);\n    border-radius: 10px;\n    background: #1a2330;\n}\n\n.diagnostic-item small {\n    display: block;\n    color: var(--muted);\n}\n\n.diagnostic-item strong {\n    display: block;\n    margin-top: 4px;\n}\n\n.protection {\n    margin-top: 13px;\n    padding: 12px;\n    border-left: 4px solid var(--green);\n    border-radius: 8px;\n    background: #18242a;\n}\n\n.protection.protected {\n    border-left-color: var(--red);\n    background: #2a1b22;\n}\n\ndetails {\n    margin-top: 13px;\n    border: 1px solid var(--line);\n    border-radius: 10px;\n}\n\nsummary {\n    padding: 11px;\n    cursor: pointer;\n}\n\npre {\n    max-height: 420px;\n    margin: 0;\n    padding: 13px;\n    overflow: auto;\n    border-top: 1px solid var(--line);\n    color: #d8e2ef;\n    background: #090e15;\n    font: 12px/1.55 Consolas, monospace;\n    white-space: pre-wrap;\n}\n\n.loading {\n    color: var(--yellow);\n}\n\n.transit-results {\n    margin-top: 16px;\n}\n\n.transit-results-table {\n    margin-top: 0;\n    border: 0;\n    border-top: 1px solid var(--line);\n    border-radius: 0 0 10px 10px;\n}\n\n@media (max-width: 900px) {\n    .search-form {\n        grid-template-columns: 1fr 1fr;\n    }\n\n    .diagnostics-grid {\n        grid-template-columns: 1fr 1fr;\n    }\n}\n\n@media (max-width: 620px) {\n    body {\n        padding: 16px 8px;\n    }\n\n    .card {\n        padding: 16px;\n    }\n\n    .heading {\n        flex-direction: column;\n    }\n\n    .search-form,\n    .diagnostics-grid {\n        grid-template-columns: 1fr;\n    }\n}\n\n/* PORTSEC_CYBERPUNK_UI_V1_CSS */\n:root {\n    --cyber-bg: #05070b;\n    --cyber-panel: rgba(8, 15, 25, 0.94);\n    --cyber-panel-2: rgba(12, 23, 36, 0.92);\n    --cyber-line: rgba(0, 246, 255, 0.24);\n    --cyber-cyan: #00f6ff;\n    --cyber-lime: #b7ff00;\n    --cyber-toxic: #efff00;\n    --cyber-pink: #ff2bd6;\n    --cyber-purple: #8f38ff;\n    --cyber-orange: #ff7a00;\n    --cyber-red: #ff3158;\n    --cyber-green: #31ff9b;\n    --cyber-text: #ecfff9;\n    --cyber-muted: #92a9b6;\n    --cyber-shadow:\n        0 0 12px rgba(0, 246, 255, 0.18),\n        0 0 36px rgba(143, 56, 255, 0.10);\n}\n\nhtml {\n    color-scheme: dark;\n    background: #05070b;\n}\n\nbody.portsec-cyber {\n    position: relative;\n    overflow-x: hidden;\n    padding: 28px 18px 60px;\n    background:\n        radial-gradient(\n            circle at 12% 8%,\n            rgba(255, 43, 214, 0.18),\n            transparent 26%\n        ),\n        radial-gradient(\n            circle at 88% 4%,\n            rgba(183, 255, 0, 0.16),\n            transparent 24%\n        ),\n        radial-gradient(\n            circle at 50% 100%,\n            rgba(0, 246, 255, 0.15),\n            transparent 34%\n        ),\n        linear-gradient(145deg, #030509 0%, #08111b 50%, #05070b 100%);\n    color: var(--cyber-text);\n    font-family:\n        "Segoe UI",\n        "DejaVu Sans",\n        Arial,\n        sans-serif;\n}\n\nbody.portsec-cyber::before {\n    content: "";\n    position: fixed;\n    inset: 0;\n    z-index: -2;\n    pointer-events: none;\n    background-image:\n        linear-gradient(\n            rgba(0, 246, 255, 0.06) 1px,\n            transparent 1px\n        ),\n        linear-gradient(\n            90deg,\n            rgba(255, 43, 214, 0.045) 1px,\n            transparent 1px\n        );\n    background-size: 42px 42px;\n    transform: perspective(600px) rotateX(58deg) scale(1.65);\n    transform-origin: center bottom;\n    animation: cyber-grid-move 18s linear infinite;\n}\n\nbody.portsec-cyber.cyber-scanlines::after {\n    content: "";\n    position: fixed;\n    inset: 0;\n    z-index: 900;\n    pointer-events: none;\n    opacity: 0.17;\n    background:\n        repeating-linear-gradient(\n            0deg,\n            rgba(255, 255, 255, 0.035) 0,\n            rgba(255, 255, 255, 0.035) 1px,\n            transparent 1px,\n            transparent 4px\n        );\n    mix-blend-mode: overlay;\n}\n\nbody.portsec-cyber.cyber-uv {\n    --cyber-cyan: #8f38ff;\n    --cyber-lime: #ff2bd6;\n    --cyber-toxic: #00f6ff;\n    --cyber-pink: #b7ff00;\n    --cyber-purple: #00f6ff;\n}\n\nbody.portsec-cyber.cyber-toxic {\n    --cyber-cyan: #00f6ff;\n    --cyber-lime: #b7ff00;\n    --cyber-toxic: #efff00;\n    --cyber-pink: #ff2bd6;\n    --cyber-purple: #8f38ff;\n}\n\nbody.portsec-cyber.cyber-no-pulse *,\nbody.portsec-cyber.cyber-no-pulse *::before,\nbody.portsec-cyber.cyber-no-pulse *::after {\n    animation: none !important;\n}\n\nbody.portsec-cyber .card {\n    position: relative;\n    z-index: 1;\n    width: min(1560px, 100%);\n    max-width: 1560px;\n    margin: 0 auto;\n    padding: 22px;\n    border: 1px solid var(--cyber-line);\n    border-radius: 22px;\n    background:\n        linear-gradient(\n            145deg,\n            rgba(10, 20, 32, 0.97),\n            rgba(5, 10, 18, 0.96)\n        );\n    box-shadow:\n        0 28px 80px rgba(0, 0, 0, 0.62),\n        var(--cyber-shadow),\n        inset 0 0 45px rgba(0, 246, 255, 0.025);\n    backdrop-filter: blur(18px);\n}\n\nbody.portsec-cyber .card::before {\n    content: "";\n    position: absolute;\n    inset: 0;\n    pointer-events: none;\n    border-radius: inherit;\n    padding: 1px;\n    background:\n        linear-gradient(\n            115deg,\n            var(--cyber-cyan),\n            transparent 28%,\n            transparent 70%,\n            var(--cyber-pink)\n        );\n    -webkit-mask:\n        linear-gradient(#fff 0 0) content-box,\n        linear-gradient(#fff 0 0);\n    -webkit-mask-composite: xor;\n    mask-composite: exclude;\n}\n\n.cyber-command-bar {\n    display: grid;\n    grid-template-columns: minmax(250px, 1fr) auto;\n    gap: 14px;\n    align-items: center;\n    margin: 0 0 20px;\n    padding: 16px;\n    border: 1px solid rgba(0, 246, 255, 0.25);\n    border-radius: 16px;\n    background:\n        linear-gradient(\n            90deg,\n            rgba(0, 246, 255, 0.075),\n            rgba(255, 43, 214, 0.065)\n        );\n    box-shadow:\n        inset 0 0 22px rgba(0, 246, 255, 0.035),\n        0 0 22px rgba(0, 246, 255, 0.08);\n}\n\n.cyber-brand {\n    display: flex;\n    gap: 13px;\n    align-items: center;\n}\n\n.cyber-brand-mark {\n    display: grid;\n    place-items: center;\n    width: 48px;\n    height: 48px;\n    border: 1px solid var(--cyber-toxic);\n    border-radius: 13px 4px 13px 4px;\n    color: #071009;\n    background:\n        linear-gradient(\n            135deg,\n            var(--cyber-toxic),\n            var(--cyber-lime)\n        );\n    box-shadow:\n        0 0 18px rgba(183, 255, 0, 0.48);\n    font-weight: 1000;\n    letter-spacing: -0.08em;\n    transform: skew(-7deg);\n}\n\n.cyber-brand-copy strong {\n    display: block;\n    color: var(--cyber-text);\n    font-size: clamp(17px, 2vw, 24px);\n    line-height: 1;\n    letter-spacing: 0.055em;\n    text-transform: uppercase;\n    text-shadow:\n        0 0 10px rgba(0, 246, 255, 0.35);\n}\n\n.cyber-brand-copy span {\n    display: block;\n    margin-top: 6px;\n    color: var(--cyber-muted);\n    font: 700 11px/1.4 monospace;\n    letter-spacing: 0.11em;\n    text-transform: uppercase;\n}\n\n.cyber-controls {\n    display: flex;\n    justify-content: flex-end;\n    gap: 7px;\n    flex-wrap: wrap;\n}\n\n.cyber-ui-button {\n    min-width: 86px;\n    padding: 9px 11px !important;\n    border: 1px solid rgba(0, 246, 255, 0.35) !important;\n    border-radius: 8px 2px 8px 2px !important;\n    color: var(--cyber-cyan) !important;\n    background: rgba(0, 246, 255, 0.06) !important;\n    box-shadow: none !important;\n    font: 900 11px/1 monospace !important;\n    letter-spacing: 0.08em;\n    text-transform: uppercase;\n}\n\n.cyber-ui-button:hover,\n.cyber-ui-button.active {\n    color: #041014 !important;\n    background:\n        linear-gradient(\n            90deg,\n            var(--cyber-cyan),\n            var(--cyber-lime)\n        ) !important;\n    box-shadow:\n        0 0 15px rgba(0, 246, 255, 0.35) !important;\n    transform: translateY(-1px);\n}\n\nbody.portsec-cyber h1 {\n    margin: 0 0 8px;\n    color: var(--cyber-text);\n    font-size: clamp(29px, 4vw, 54px);\n    letter-spacing: -0.04em;\n    text-transform: uppercase;\n    text-shadow:\n        2px 0 0 rgba(255, 43, 214, 0.55),\n        -2px 0 0 rgba(0, 246, 255, 0.48),\n        0 0 22px rgba(0, 246, 255, 0.16);\n}\n\nbody.portsec-cyber h1::after {\n    content: " // ANSIBLE NETWORK OPS";\n    color: var(--cyber-toxic);\n    font: 900 12px/1 monospace;\n    letter-spacing: 0.12em;\n    white-space: nowrap;\n}\n\nbody.portsec-cyber .subtitle {\n    margin: 0 0 20px;\n    color: var(--cyber-muted);\n    font: 700 13px/1.6 monospace;\n}\n\n.cyber-status-strip {\n    display: flex;\n    gap: 8px;\n    flex-wrap: wrap;\n    margin: 0 0 17px;\n}\n\n.cyber-chip {\n    padding: 7px 10px;\n    border: 1px solid var(--cyber-line);\n    border-radius: 999px;\n    color: var(--cyber-muted);\n    background: rgba(0, 0, 0, 0.24);\n    font: 800 11px/1 monospace;\n    text-transform: uppercase;\n}\n\n.cyber-chip.live {\n    color: #06110a;\n    border-color: var(--cyber-green);\n    background: var(--cyber-green);\n    box-shadow: 0 0 13px rgba(49, 255, 155, 0.31);\n}\n\n.cyber-chip.cisco {\n    color: var(--cyber-cyan);\n    border-color: rgba(0, 246, 255, 0.48);\n}\n\n.cyber-chip.huawei {\n    color: var(--cyber-pink);\n    border-color: rgba(255, 43, 214, 0.48);\n}\n\n.cyber-chip.extreme {\n    color: var(--cyber-toxic);\n    border-color: rgba(239, 255, 0, 0.48);\n}\n\nbody.portsec-cyber form {\n    display: grid;\n    grid-template-columns: minmax(180px, 240px) minmax(260px, 1fr) auto;\n    gap: 11px;\n    align-items: stretch;\n    margin: 0;\n    padding: 15px;\n    border: 1px solid rgba(143, 56, 255, 0.28);\n    border-radius: 14px;\n    background:\n        linear-gradient(\n            120deg,\n            rgba(143, 56, 255, 0.065),\n            rgba(0, 246, 255, 0.035)\n        );\n}\n\nbody.portsec-cyber select,\nbody.portsec-cyber input {\n    min-height: 50px;\n    padding: 13px 15px;\n    border: 1px solid rgba(0, 246, 255, 0.28);\n    border-radius: 9px 3px 9px 3px;\n    outline: 0;\n    color: var(--cyber-text);\n    background: rgba(2, 8, 14, 0.87);\n    font: 750 15px/1.2 monospace;\n    box-shadow:\n        inset 0 0 16px rgba(0, 246, 255, 0.035);\n    transition:\n        border-color 0.18s ease,\n        box-shadow 0.18s ease,\n        transform 0.18s ease;\n}\n\nbody.portsec-cyber select:focus,\nbody.portsec-cyber input:focus {\n    border-color: var(--cyber-cyan);\n    box-shadow:\n        0 0 0 3px rgba(0, 246, 255, 0.10),\n        0 0 18px rgba(0, 246, 255, 0.18);\n    transform: translateY(-1px);\n}\n\nbody.portsec-cyber button {\n    position: relative;\n    overflow: hidden;\n    padding: 12px 16px;\n    border: 1px solid rgba(0, 246, 255, 0.25);\n    border-radius: 9px 3px 9px 3px;\n    color: #031014;\n    background:\n        linear-gradient(\n            90deg,\n            var(--cyber-cyan),\n            var(--cyber-lime)\n        );\n    box-shadow:\n        0 0 14px rgba(0, 246, 255, 0.18);\n    font-weight: 1000;\n    letter-spacing: 0.025em;\n    cursor: pointer;\n    transition:\n        transform 0.17s ease,\n        filter 0.17s ease,\n        box-shadow 0.17s ease;\n}\n\nbody.portsec-cyber button::before {\n    content: "";\n    position: absolute;\n    inset: -120% 45%;\n    background: rgba(255, 255, 255, 0.42);\n    transform: rotate(20deg);\n    transition: transform 0.36s ease;\n}\n\nbody.portsec-cyber button:hover {\n    filter: saturate(1.35) brightness(1.08);\n    transform: translateY(-2px);\n    box-shadow:\n        0 0 18px rgba(0, 246, 255, 0.35),\n        0 0 34px rgba(183, 255, 0, 0.15);\n}\n\nbody.portsec-cyber button:hover::before {\n    transform: translateX(230%) rotate(20deg);\n}\n\nbody.portsec-cyber button:disabled {\n    cursor: not-allowed;\n    filter: grayscale(0.85);\n    opacity: 0.48;\n    transform: none;\n}\n\nbody.portsec-cyber .cyber-search-button {\n    min-width: 150px;\n    color: #041012;\n    background:\n        linear-gradient(\n            90deg,\n            var(--cyber-cyan),\n            var(--cyber-toxic)\n        );\n}\n\nbody.portsec-cyber .cyber-action-sticky {\n    color: #160010;\n    border-color: rgba(255, 43, 214, 0.68);\n    background:\n        linear-gradient(\n            90deg,\n            var(--cyber-pink),\n            #ff72e7\n        );\n    box-shadow: 0 0 16px rgba(255, 43, 214, 0.28);\n}\n\nbody.portsec-cyber .cyber-action-lockdown {\n    color: #071000;\n    border-color: rgba(183, 255, 0, 0.72);\n    background:\n        linear-gradient(\n            90deg,\n            var(--cyber-lime),\n            var(--cyber-toxic)\n        );\n    box-shadow: 0 0 16px rgba(183, 255, 0, 0.30);\n}\n\nbody.portsec-cyber .cyber-action-blackhole {\n    color: #160800;\n    border-color: rgba(255, 122, 0, 0.72);\n    background:\n        linear-gradient(\n            90deg,\n            var(--cyber-orange),\n            var(--cyber-toxic)\n        );\n    box-shadow: 0 0 16px rgba(255, 122, 0, 0.28);\n}\n\nbody.portsec-cyber .cyber-action-danger {\n    color: #170006;\n    border-color: rgba(255, 49, 88, 0.72);\n    background:\n        linear-gradient(\n            90deg,\n            var(--cyber-red),\n            var(--cyber-pink)\n        );\n    box-shadow: 0 0 16px rgba(255, 49, 88, 0.28);\n}\n\nbody.portsec-cyber .cyber-action-cancel {\n    color: var(--cyber-muted);\n    border-color: rgba(146, 169, 182, 0.30);\n    background: rgba(146, 169, 182, 0.08);\n    box-shadow: none;\n}\n\nbody.portsec-cyber .summary {\n    margin-top: 17px;\n    padding: 12px 14px;\n    border-left: 4px solid var(--cyber-cyan);\n    border-radius: 7px;\n    color: var(--cyber-text);\n    background:\n        linear-gradient(\n            90deg,\n            rgba(0, 246, 255, 0.11),\n            transparent\n        );\n    font: 800 13px/1.5 monospace;\n}\n\nbody.portsec-cyber table {\n    width: 100%;\n    margin-top: 17px;\n    border-collapse: separate;\n    border-spacing: 0;\n    border: 1px solid rgba(0, 246, 255, 0.18);\n    border-radius: 13px;\n    overflow: hidden;\n    background: rgba(2, 7, 12, 0.54);\n    box-shadow:\n        inset 0 0 24px rgba(0, 246, 255, 0.025);\n}\n\nbody.portsec-cyber th,\nbody.portsec-cyber td {\n    padding: 12px 11px;\n    border: 0;\n    border-right: 1px solid rgba(0, 246, 255, 0.075);\n    border-bottom: 1px solid rgba(0, 246, 255, 0.075);\n    text-align: left;\n    vertical-align: top;\n}\n\nbody.portsec-cyber th {\n    position: sticky;\n    top: 0;\n    z-index: 2;\n    color: var(--cyber-toxic);\n    background:\n        linear-gradient(\n            90deg,\n            rgba(143, 56, 255, 0.28),\n            rgba(0, 246, 255, 0.12)\n        );\n    font: 1000 11px/1.3 monospace;\n    letter-spacing: 0.07em;\n    text-transform: uppercase;\n}\n\nbody.portsec-cyber td {\n    color: #d7e9ee;\n    font-size: 13px;\n}\n\nbody.portsec-cyber tbody tr {\n    transition:\n        background 0.18s ease,\n        transform 0.18s ease,\n        box-shadow 0.18s ease;\n}\n\nbody.portsec-cyber tbody tr:nth-child(even) {\n    background: rgba(255, 255, 255, 0.018);\n}\n\nbody.portsec-cyber tbody tr:hover {\n    position: relative;\n    z-index: 1;\n    background: rgba(0, 246, 255, 0.065);\n    box-shadow:\n        inset 4px 0 0 var(--cyber-cyan),\n        0 0 18px rgba(0, 246, 255, 0.06);\n}\n\nbody.portsec-cyber tr.cyber-vendor-cisco {\n    box-shadow: inset 4px 0 0 var(--cyber-cyan);\n}\n\nbody.portsec-cyber tr.cyber-vendor-huawei {\n    box-shadow: inset 4px 0 0 var(--cyber-pink);\n}\n\nbody.portsec-cyber tr.cyber-vendor-extreme {\n    box-shadow: inset 4px 0 0 var(--cyber-toxic);\n}\n\nbody.portsec-cyber tr.cyber-row-blackhole {\n    background:\n        linear-gradient(\n            90deg,\n            rgba(255, 122, 0, 0.11),\n            transparent 45%\n        );\n}\n\nbody.portsec-cyber tr.cyber-row-lockdown {\n    background:\n        linear-gradient(\n            90deg,\n            rgba(183, 255, 0, 0.08),\n            transparent 45%\n        );\n}\n\nbody.portsec-cyber tr.cyber-row-sticky {\n    background:\n        linear-gradient(\n            90deg,\n            rgba(255, 43, 214, 0.075),\n            transparent 45%\n        );\n}\n\nbody.portsec-cyber .good {\n    color: var(--cyber-green);\n    text-shadow: 0 0 10px rgba(49, 255, 155, 0.22);\n}\n\nbody.portsec-cyber .warn {\n    color: var(--cyber-toxic);\n    text-shadow: 0 0 10px rgba(239, 255, 0, 0.20);\n}\n\nbody.portsec-cyber .bad {\n    color: var(--cyber-red);\n    text-shadow: 0 0 10px rgba(255, 49, 88, 0.24);\n}\n\nbody.portsec-cyber .message {\n    margin-top: 18px;\n    padding: 14px;\n    border: 1px solid rgba(255, 49, 88, 0.50);\n    border-left: 5px solid var(--cyber-red);\n    border-radius: 9px;\n    color: #ffe5eb;\n    background:\n        linear-gradient(\n            90deg,\n            rgba(255, 49, 88, 0.15),\n            rgba(255, 43, 214, 0.05)\n        );\n    box-shadow: 0 0 18px rgba(255, 49, 88, 0.09);\n    font-family: monospace;\n    white-space: pre-wrap;\n}\n\nbody.portsec-cyber.cyber-compact th,\nbody.portsec-cyber.cyber-compact td {\n    padding: 7px 8px;\n    font-size: 11px;\n}\n\n@keyframes cyber-grid-move {\n    from {\n        background-position: 0 0, 0 0;\n    }\n    to {\n        background-position: 0 42px, 42px 0;\n    }\n}\n\n@media (max-width: 900px) {\n    .cyber-command-bar {\n        grid-template-columns: 1fr;\n    }\n\n    .cyber-controls {\n        justify-content: flex-start;\n    }\n\n    body.portsec-cyber form {\n        grid-template-columns: 1fr;\n    }\n\n    body.portsec-cyber select {\n        width: 100%;\n    }\n\n    body.portsec-cyber .card {\n        padding: 14px;\n    }\n\n    body.portsec-cyber table {\n        display: block;\n        overflow-x: auto;\n        white-space: nowrap;\n    }\n}\n\n@media (prefers-reduced-motion: reduce) {\n    body.portsec-cyber *,\n    body.portsec-cyber *::before,\n    body.portsec-cyber *::after {\n        animation: none !important;\n        transition: none !important;\n    }\n}\n\n\n/* PORTSEC_CYBERPUNK_UI_V2_CSS */\n\n/*\n * Clarity layer. Operational HTML and action handlers are untouched.\n */\n\nbody.portsec-cyber {\n    -webkit-font-smoothing: antialiased;\n    -moz-osx-font-smoothing: grayscale;\n    text-rendering: geometricPrecision;\n}\n\nbody.portsec-cyber.cyber-scanlines::after {\n    display: none !important;\n}\n\nbody.portsec-cyber h1,\nbody.portsec-cyber h1::after,\nbody.portsec-cyber .cyber-brand-copy strong,\nbody.portsec-cyber .cyber-brand-copy span,\nbody.portsec-cyber .cyber-chip,\nbody.portsec-cyber th,\nbody.portsec-cyber button,\nbody.portsec-cyber select,\nbody.portsec-cyber input {\n    filter: none !important;\n    -webkit-filter: none !important;\n}\n\nbody.portsec-cyber h1 {\n    font-size: clamp(34px, 4.4vw, 60px) !important;\n    font-weight: 950 !important;\n    line-height: 1.04 !important;\n    letter-spacing: -0.035em !important;\n    text-shadow:\n        1px 0 0 rgba(255, 43, 214, 0.50),\n        -1px 0 0 rgba(0, 246, 255, 0.48) !important;\n}\n\nbody.portsec-cyber h1::after {\n    color: var(--cyber-toxic) !important;\n    font-family:\n        "DejaVu Sans Mono",\n        "Liberation Mono",\n        monospace !important;\n    font-size: clamp(14px, 1.3vw, 18px) !important;\n    font-weight: 1000 !important;\n    line-height: 1 !important;\n    letter-spacing: 0.055em !important;\n    text-shadow: none !important;\n}\n\nbody.portsec-cyber .cyber-brand-copy strong {\n    font-size: clamp(20px, 2.2vw, 29px) !important;\n    font-weight: 950 !important;\n    line-height: 1.05 !important;\n    letter-spacing: 0.035em !important;\n    text-shadow: none !important;\n}\n\nbody.portsec-cyber .cyber-brand-copy span {\n    margin-top: 7px !important;\n    color: #d9edf4 !important;\n    font-family:\n        "DejaVu Sans Mono",\n        "Liberation Mono",\n        monospace !important;\n    font-size: 12px !important;\n    font-weight: 900 !important;\n    line-height: 1.25 !important;\n    letter-spacing: 0.065em !important;\n    text-shadow: none !important;\n}\n\nbody.portsec-cyber .cyber-command-bar {\n    grid-template-columns: minmax(290px, 1fr) auto !important;\n}\n\nbody.portsec-cyber .cyber-controls {\n    gap: 9px !important;\n}\n\nbody.portsec-cyber .cyber-ui-button {\n    min-width: 105px !important;\n    padding: 11px 15px !important;\n    font-size: 13px !important;\n    font-weight: 1000 !important;\n    line-height: 1 !important;\n    letter-spacing: 0.055em !important;\n    text-shadow: none !important;\n}\n\nbody.portsec-cyber .cyber-status-strip {\n    gap: 11px !important;\n    margin: 2px 0 19px !important;\n}\n\nbody.portsec-cyber .cyber-chip {\n    padding: 10px 15px !important;\n    border-width: 1px !important;\n    border-radius: 10px 3px 10px 3px !important;\n    color: #f4fbff !important;\n    background: rgba(3, 9, 16, 0.88) !important;\n    font-family:\n        "DejaVu Sans Mono",\n        "Liberation Mono",\n        monospace !important;\n    font-size: 14px !important;\n    font-weight: 1000 !important;\n    line-height: 1 !important;\n    letter-spacing: 0.045em !important;\n    text-shadow: none !important;\n}\n\nbody.portsec-cyber .cyber-chip:nth-child(1) {\n    color: var(--cyber-cyan) !important;\n    border-color: var(--cyber-cyan) !important;\n    box-shadow:\n        0 0 13px rgba(0, 246, 255, 0.14) !important;\n}\n\nbody.portsec-cyber .cyber-chip:nth-child(2) {\n    color: #ffffff !important;\n    border-color: var(--cyber-pink) !important;\n    box-shadow:\n        0 0 13px rgba(255, 43, 214, 0.14) !important;\n}\n\nbody.portsec-cyber th {\n    padding: 15px 13px !important;\n    color: var(--cyber-toxic) !important;\n    font-family:\n        "DejaVu Sans",\n        "Liberation Sans",\n        Arial,\n        sans-serif !important;\n    font-size: 14px !important;\n    font-weight: 1000 !important;\n    line-height: 1.2 !important;\n    letter-spacing: 0.035em !important;\n    text-shadow: none !important;\n}\n\nbody.portsec-cyber td {\n    font-size: 14px !important;\n    line-height: 1.42 !important;\n}\n\nbody.portsec-cyber button {\n    text-shadow: none !important;\n}\n\nbody.portsec-cyber button::before {\n    display: none !important;\n}\n\nbody.portsec-cyber .cyber-action-sticky,\nbody.portsec-cyber .cyber-action-lockdown,\nbody.portsec-cyber .cyber-action-blackhole,\nbody.portsec-cyber .cyber-action-danger,\nbody.portsec-cyber .cyber-search-button {\n    min-height: 42px !important;\n    padding: 11px 15px !important;\n    font-family:\n        "DejaVu Sans",\n        "Liberation Sans",\n        Arial,\n        sans-serif !important;\n    font-size: 13px !important;\n    font-weight: 950 !important;\n    line-height: 1.16 !important;\n    letter-spacing: 0.005em !important;\n}\n\nbody.portsec-cyber .summary {\n    font-size: 14px !important;\n    font-weight: 900 !important;\n    text-shadow: none !important;\n}\n\nbody.portsec-cyber select,\nbody.portsec-cyber input {\n    font-size: 16px !important;\n    font-weight: 850 !important;\n    text-shadow: none !important;\n}\n\n@media (max-width: 900px) {\n    body.portsec-cyber .cyber-command-bar {\n        grid-template-columns: 1fr !important;\n    }\n\n    body.portsec-cyber h1::after {\n        display: block;\n        margin-top: 9px;\n        white-space: normal;\n    }\n\n    body.portsec-cyber .cyber-chip {\n        font-size: 12px !important;\n    }\n\n    body.portsec-cyber th {\n        font-size: 12px !important;\n    }\n}\n\n\n\n/* ACTIONS-15: UV-only centered table */\nbody.portsec-cyber th,\nbody.portsec-cyber td {\n    text-align: center !important;\n    vertical-align: middle !important;\n}\n\nbody.portsec-cyber td .actions {\n    justify-content: center !important;\n    align-items: center !important;\n}\n\nbody.portsec-cyber td > div[style*="display:flex"] {\n    justify-content: center !important;\n}\n\nbody.portsec-cyber [data-cyber-toggle="toxic"] {\n    display: none !important;\n}\n\n\n.phase-security-cell {\n    min-width: 190px;\n    vertical-align: middle;\n}\n.phase-security-stack {\n    display: flex;\n    flex-direction: column;\n    align-items: center;\n    justify-content: center;\n    gap: 10px;\n}\n.phase-security-btn {\n    min-width: 138px;\n    border: 1px solid rgba(255,255,255,.28);\n    color: #17121e;\n    font-weight: 900;\n    letter-spacing: .7px;\n    background-size: 220% 220%;\n    box-shadow: 0 0 14px rgba(255, 216, 77, .16);\n}\n.phase-security-btn-1 {\n    background-image: linear-gradient(110deg, #7b2cff 0%, #ffd84d 52%, #ff8a2b 100%);\n    animation: phaseSecurityFlow 5s ease-in-out infinite;\n}\n.phase-security-btn-2 {\n    background-image: linear-gradient(110deg, #ff8a2b 0%, #ffd84d 52%, #7b2cff 100%);\n    animation: phaseSecurityFlowReverse 5s ease-in-out infinite;\n}\n.phase-security-btn:hover {\n    filter: brightness(1.08);\n    transform: translateY(-1px);\n}\n@keyframes phaseSecurityFlow {\n    0%, 100% { background-position: 0% 50%; }\n    50% { background-position: 100% 50%; }\n}\n@keyframes phaseSecurityFlowReverse {\n    0%, 100% { background-position: 100% 50%; }\n    50% { background-position: 0% 50%; }\n}\n\n\n/* ACTIONS-31: clean operator UI */\nbody.portsec-cyber [data-cyber-toggle="uv"] {\n    display: none !important;\n}\n\nbody.portsec-cyber .portsec-find-color {\n    color: #041012 !important;\n    background: linear-gradient(\n        90deg,\n        var(--cyber-cyan),\n        var(--cyber-toxic)\n    ) !important;\n}\n\nbody.portsec-cyber .phase-security-btn.portsec-find-color {\n    animation: none !important;\n    background-size: auto !important;\n}\n\n</style>\n<style id="shield-quiet-restart-v1">\nhtml body .card .message,\nhtml body .card .summary,\nhtml body .card .nexus-empty-state {display:none!important;}\nhtml body.portsec-cyber .shield-restart-btn {background:linear-gradient(120deg,#44216c,#973fe0)!important;border:1px solid #ba77ff!important;color:#fff!important;max-width:100%;white-space:normal;}\nhtml body.portsec-cyber .shield-restart-btn:disabled {opacity:.43!important;cursor:not-allowed!important;}\nhtml body.portsec-cyber .shield-extreme-actions {display:flex!important;flex-direction:row!important;flex-wrap:wrap!important;gap:6px!important;}\nhtml body.portsec-cyber .shield-extreme-actions .phase-security-btn {min-width:0!important;max-width:100%;}\n</style>\n</head>\n<body>\n<div class="card">\n    <div class="heading">\n        <div>\n            <h1>Port Security</h1>\n            <div class="subtitle">\n            </div>\n            <div class="version">\n                Backend {{ version }}\n            </div>\n        </div>\n        <div class="top-links">\n            <a class="link-button pentium-button" href="/core-lookup">\n                INTEL PENTIUM\n            </a>\n            <a class="link-button secondary" href="/switch-map">\n                SWITCH MAP\n            </a>\n            <a class="link-button secondary" href="/audit">\n                Журнал\n            </a>\n        </div>\n    </div>\n\n    <form class="search-form" method="post" id="searchForm">\n        <select name="site" required>\n            <option\n                value="ZH"\n                {% if site == "ZH" %}selected{% endif %}\n            >Житная</option>\n            <option\n                value="DM"\n                {% if site == "DM" %}selected{% endif %}\n            >Дмитровка</option>\n            <option\n                value="NR"\n                {% if site == "NR" %}selected{% endif %}\n            >Нарвская</option>\n            <!-- ACTIONS-14: AKS VLG CBZ GKC site catalog -->\n            <option\n                value="AKS"\n                {% if site == "AKS" %}selected{% endif %}\n            >Санаторий</option>\n            <option\n                value="VLG"\n                {% if site == "VLG" %}selected{% endif %}\n            >Волгоградка</option>\n            <option\n                value="CBZ"\n                {% if site == "CBZ" %}selected{% endif %}\n            >Верхние Поля</option>\n            <option\n                value="GKC"\n                {% if site == "GKC" %}selected{% endif %}\n            >Больничка</option>\n            <option\n                value="MZH"\n                {% if site == "MZH" %}selected{% endif %}\n            >Мажоров переулок</option>\n        </select>\n\n        <input\n            name="mac"\n            value="{{ mac }}"\n            placeholder="MAC или последние четыре символа"\n            autocomplete="off"\n            required\n        >\n\n        <button type="submit">\n            Найти\n        </button>\n\n        <a class="link-button secondary" href="/">\n            Очистить\n        </a>\n    </form>\n\n    {% if error %}\n    <div class="message">{{ error }}</div>\n    {% endif %}\n\n    {% if searched and not error %}\n    {% if rows %}\n    <div class="table-wrap">\n    <table>\n        <thead>\n        <tr>\n            <th>Коммутатор</th>\n            <th>IP</th>\n            <th>Порт</th>\n            <th>Устройства на порту</th>\n            <th>BLACKHOLE</th>\n            <th>Снятие порт секьюрити</th>\n                </tr>\n        </thead>\n        <tbody>\n        {% for row in rows %}\n        {% set row_index = loop.index0 %}\n        <tr class="result-row">\n            <td>{{ row.switch }}</td>\n            <td>{{ row.host }}</td>\n            <td>{{ row.port }}</td>\n            <td>\n                {% if row.is_transit %}\n                    <div>\n                        <strong>ТРАНЗИТ / TRUNK</strong>\n                    </div>\n                    <div style="margin-top:6px;">\n                        Искомый MAC:\n                        {{ row.mac }} /\n                        VLAN {{ row.vlan }} /\n                        {{ row.entry_type }}\n                    </div>\n                    <div style="margin-top:6px;">\n                        Всего MAC на порту:\n                        {{ row.device_count }}\n                    </div>\n                    <div>\n                        Записей MAC/VLAN/тип:\n                        {{ row.port_entry_count }}\n                    </div>\n                    <div class="warn" style="margin-top:6px;">\n                        Полный список MAC скрыт для транзитного порта.\n                    </div>\n                {% elif row.port_devices %}\n                    {% for port_device in row.port_devices %}\n                    <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin:6px 0;">\n                        <span>\n                            {{ port_device.mac }} /\n                            VLAN {{ port_device.vlan }} /\n                            {{ port_device.entry_type }}\n                        </span>\n{% if port_device.action_token\n                              and port_device.can_remove_blackhole %}\n                        <button\n                            type="button"\n                            class="mini secondary action-row"\n                            data-action="remove_blackhole"\n                            data-token="{{ port_device.action_token }}"\n                            data-target="diagnostics-{{ row_index }}"\n                        >Снять этот blackhole</button>\n                        {% endif %}\n                    </div>\n                    {% endfor %}\n                {% else %}\n                    —\n                {% endif %}\n            </td>\n            <td>\n                {% if row.status %}\n                    {% if row.failed %}\n                        <span class="bad">{{ row.status }}</span>\n                    {% else %}\n                        <span class="warn">{{ row.status }}</span>\n                    {% endif %}\n                {% elif row.is_blackholed %}\n                    <span class="bad">Да</span>\n                {% else %}\n                    <span class="good">Нет</span>\n                {% endif %}\n            </td>\n                        <td class="phase-security-cell">\n                {% if row.phase_action_device %}\n                    {% set phase_device = row.phase_action_device %}\n                    {% if phase_device.action_token and phase_device.can_cisco_portsec %}\n                    <div class="phase-security-stack">\n                        <button\n                            type="button"\n                            class="mini action-row phase-security-btn cyber-search-button portsec-find-color"\n                            data-action="cisco_portsec"\n                            data-token="{{ phase_device.action_token }}"\n                            data-target="diagnostics-{{ row_index }}"\n                        >outlook end</button>\n                    </div>\n                    {% elif phase_device.action_token and phase_device.can_huawei_phases %}\n                    <div class="phase-security-stack">\n                        <button\n                            type="button"\n                            class="mini action-row phase-security-btn phase-security-btn-1 cyber-search-button portsec-find-color"\n                            data-action="huawei_phase1"\n                            data-token="{{ phase_device.action_token }}"\n                            data-target="diagnostics-{{ row_index }}"\n                        >outlook end</button>\n                    </div>\n                    {% elif phase_device.action_token and phase_device.can_extreme_phases %}\n                    <div class="phase-security-stack shield-extreme-actions">\n                        <button\n                            type="button"\n                            class="mini action-row phase-security-btn phase-security-btn-1 cyber-search-button portsec-find-color"\n                            data-action="extreme_phase1"\n                            data-token="{{ phase_device.action_token }}"\n                            data-target="diagnostics-{{ row_index }}"\n                         data-chain="extreme_phase1,extreme_phase2" data-chain-pause="10">outlook end</button>\n                    </div>\n                    {% endif %}\n                {% endif %}\n            </td>\n\n        </tr>\n        {% if row.diagnostic_token %}\n        <tr\n            class="diagnostics-row"\n            id="diagnostics-{{ loop.index0 }}"\n            hidden\n        >\n            <td colspan="9" class="diagnostics-cell">\n                <div class="diagnostics-panel"></div>\n            </td>\n        </tr>\n        {% endif %}\n        {% endfor %}\n        </tbody>\n    </table>\n    </div>\n    {% elif not violation_rows and not huawei_violation_rows %}\n    <div class="summary">\n        Совпадений по MAC не найдено.\n    </div>\n    {% endif %}\n\n    {% if violation_rows %}\n    <div class="summary" style="margin-top:20px;color:var(--yellow);font-weight:700;">\n        Port Security Violation / журнал Cisco ({{ violation_rows|length }})\n    </div>\n    <div class="summary">\n        Отдельный источник: события %PORT_SECURITY-*-PSECURE_VIOLATION из show logging.\n        Для найденного физического порта доступна та же операция PORT SECURITY.\n        Перед изменением live-precheck повторно подтверждает это нарушение на этом MAC/порту.\n    </div>\n    <div class="table-wrap">\n        <table>\n            <thead><tr>\n                <th>Коммутатор</th><th>IP</th><th>MAC</th>\n                <th>Порт нарушения</th><th>Последнее событие в журнале</th>\n                <th>Событий в полученном выводе</th><th>Статус</th><th>Действие</th>\n            </tr></thead>\n            <tbody>\n            {% for violation in violation_rows %}\n            <tr>\n                <td>{{ violation.switch }}</td>\n                <td>{{ violation.host }}</td>\n                <td>{{ violation.mac }}</td>\n                <td>{{ violation.port }}</td>\n                <td>{{ violation.last_seen }}</td>\n                <td>{{ violation.event_count }}</td>\n                <td class="warn">{{ violation.status }}</td>\n                <td class="phase-security-cell">\n                    {% if violation.action_token %}\n                    <div class="phase-security-stack">\n                        <button\n                            type="button"\n                            class="mini action-row phase-security-btn cyber-search-button portsec-find-color"\n                            data-action="cisco_portsec"\n                            data-token="{{ violation.action_token }}"\n                            data-target="violation-diagnostics-{{ loop.index0 }}"\n                        >outlook end</button>\n                    </div>\n                    {% else %}\n                    —\n                    {% endif %}\n                </td>\n            </tr>\n            {% if violation.action_token %}\n            <tr\n                class="diagnostics-row"\n                id="violation-diagnostics-{{ loop.index0 }}"\n                hidden\n            >\n                <td colspan="8" class="diagnostics-cell">\n                    <div class="diagnostics-panel"></div>\n                </td>\n            </tr>\n            {% endif %}\n            {% endfor %}\n            </tbody>\n        </table>\n    </div>\n    {% endif %}\n\n    {% if huawei_violation_rows %}\n    <div class="summary" style="margin-top:20px;color:var(--yellow);font-weight:700;">\n        Huawei Port Security / STATIC MAC FLAPPING ({{ huawei_violation_rows|length }})\n    </div>\n    <div class="summary">\n        Отдельный источник: события PORTSECSTATICFLP из display logbuffer.\n        Показываются MAC, VLAN и физический порт, на котором Huawei фиксировал flapping static MAC.\n        Для найденного порта доступны PHASE 1 (очистка) и PHASE 2 (save).\n    </div>\n    <div class="table-wrap">\n        <table>\n            <thead><tr>\n                <th>Коммутатор</th><th>IP</th><th>MAC</th><th>VLAN</th>\n                <th>Порт</th><th>Последнее событие в журнале</th>\n                <th>Событий в полученном выводе</th><th>Статус</th><th>Действие</th>\n            </tr></thead>\n            <tbody>\n            {% for violation in huawei_violation_rows %}\n            <tr>\n                <td>{{ violation.switch }}</td>\n                <td>{{ violation.host }}</td>\n                <td>{{ violation.mac }}</td>\n                <td>{{ violation.vlan }}</td>\n                <td>{{ violation.port }}</td>\n                <td>{{ violation.last_seen }}</td>\n                <td>{{ violation.event_count }}</td>\n                <td class="warn">{{ violation.status }}</td>\n                <td class="phase-security-cell">\n                    {% if violation.action_token %}\n                    <div class="phase-security-stack">\n                        <button\n                            type="button"\n                            class="mini action-row phase-security-btn phase-security-btn-1 cyber-search-button portsec-find-color"\n                            data-action="huawei_phase1"\n                            data-token="{{ violation.action_token }}"\n                            data-target="huawei-violation-diagnostics-{{ loop.index0 }}"\n                        >outlook end</button>\n                    </div>\n                    {% else %}\n                    —\n                    {% endif %}\n                </td>\n            </tr>\n            {% if violation.action_token %}\n            <tr\n                class="diagnostics-row"\n                id="huawei-violation-diagnostics-{{ loop.index0 }}"\n                hidden\n            >\n                <td colspan="9" class="diagnostics-cell">\n                    <div class="diagnostics-panel"></div>\n                </td>\n            </tr>\n            {% endif %}\n            {% endfor %}\n            </tbody>\n        </table>\n    </div>\n    {% endif %}\n{% endif %}\n</div>\n\n<script>\nfunction copyText(value) {\n    if (navigator.clipboard && window.isSecureContext) {\n        return navigator.clipboard.writeText(value);\n    }\n\n    const area = document.createElement(\'textarea\');\n    area.value = value;\n    area.style.position = \'fixed\';\n    area.style.opacity = \'0\';\n    document.body.appendChild(area);\n    area.select();\n    document.execCommand(\'copy\');\n    area.remove();\n    return Promise.resolve();\n}\n\ndocument.querySelectorAll(\'.copy-row\').forEach((button) => {\n    button.addEventListener(\'click\', () => {\n        const before = button.textContent;\n        copyText(button.dataset.copy).then(() => {\n            button.textContent = \'Скопировано\';\n            setTimeout(() => {\n                button.textContent = before;\n            }, 1200);\n        });\n    });\n});\n\nfunction addDiagnosticItem(grid, label, value) {\n    const item = document.createElement(\'div\');\n    item.className = \'diagnostic-item\';\n\n    const small = document.createElement(\'small\');\n    small.textContent = label;\n\n    const strong = document.createElement(\'strong\');\n    strong.textContent = String(value === undefined ? \'—\' : value);\n\n    item.appendChild(small);\n    item.appendChild(strong);\n    grid.appendChild(item);\n}\n\nfunction renderDiagnostics(panel, payload) {\n    panel.textContent = \'\';\n\n    const diagnostics = payload.diagnostics || {};\n    const head = document.createElement(\'div\');\n    head.className = \'diagnostics-head\';\n\n    const title = document.createElement(\'strong\');\n    title.textContent = (\n        \'Диагностика: \'\n        + payload.switch\n        + \' / \'\n        + payload.port\n    );\n    head.appendChild(title);\n    panel.appendChild(head);\n\n    const grid = document.createElement(\'div\');\n    grid.className = \'diagnostics-grid\';\n    addDiagnosticItem(grid, \'Vendor\', payload.vendor);\n    addDiagnosticItem(grid, \'Link\', diagnostics.link_state);\n    addDiagnosticItem(grid, \'Admin\', diagnostics.admin_state);\n    addDiagnosticItem(grid, \'Режим\', diagnostics.mode);\n    addDiagnosticItem(grid, \'VLAN\', diagnostics.vlan);\n    addDiagnosticItem(grid, \'Описание\', diagnostics.description);\n    addDiagnosticItem(grid, \'Скорость\', diagnostics.speed);\n    addDiagnosticItem(grid, \'Duplex\', diagnostics.duplex);\n    addDiagnosticItem(\n        grid,\n        \'Input errors\',\n        diagnostics.input_errors\n    );\n    addDiagnosticItem(\n        grid,\n        \'Output errors\',\n        diagnostics.output_errors\n    );\n    addDiagnosticItem(\n        grid,\n        \'Устройств\',\n        diagnostics.device_count\n    );\n    panel.appendChild(grid);\n\n    const protection = document.createElement(\'div\');\n    protection.className = (\n        \'protection\'\n        + (diagnostics.protected ? \' protected\' : \'\')\n    );\n\n    if (diagnostics.protected) {\n        protection.textContent = (\n            \'ЗАЩИЩЁННЫЙ ПОРТ: \'\n            + (\n                diagnostics.protection_reasons || []\n            ).join(\'; \')\n        );\n    } else {\n        protection.textContent = (\n            \'Обычный порт. Управляющие действия \'\n            + \'пока не включены.\'\n        );\n    }\n    panel.appendChild(protection);\n\n    const details = document.createElement(\'details\');\n    const summary = document.createElement(\'summary\');\n    summary.textContent = \'Сырой вывод read-only команд\';\n    details.appendChild(summary);\n\n    Object.keys(payload.commands || {}).forEach((command) => {\n        const pre = document.createElement(\'pre\');\n        pre.textContent = (\n            \'$ \'\n            + command\n            + \'\\n\'\n            + (payload.commands[command] || []).join(\'\\n\')\n        );\n        details.appendChild(pre);\n    });\n\n    panel.appendChild(details);\n}\n\ndocument.querySelectorAll(\'.diagnose-row\').forEach((button) => {\n    button.addEventListener(\'click\', async () => {\n        const target = document.getElementById(\n            button.dataset.target\n        );\n        const panel = target.querySelector(\n            \'.diagnostics-panel\'\n        );\n\n        target.hidden = false;\n        panel.classList.add(\'loading\');\n        panel.textContent = \'Выполняется read-only диагностика...\';\n        button.disabled = true;\n\n        try {\n            const response = await fetch(\n                \'/api/port-diagnostics\',\n                {\n                    method: \'POST\',\n                    headers: {\n                        \'Content-Type\': \'application/json\'\n                    },\n                    body: JSON.stringify({\n                        token: button.dataset.token\n                    })\n                }\n            );\n            const payload = await response.json();\n\n            if (!response.ok || !payload.ok) {\n                throw new Error(\n                    payload.error || \'Диагностика не выполнена\'\n                );\n            }\n\n            panel.classList.remove(\'loading\');\n            renderDiagnostics(panel, payload);\n        } catch (error) {\n            panel.classList.remove(\'loading\');\n            panel.classList.add(\'bad\');\n            panel.textContent = error.message;\n        } finally {\n            button.disabled = false;\n        }\n    });\n});\n\ndocument.querySelectorAll(\'.action-row\').forEach((button) => {\n    button.addEventListener(\'click\', async () => {\n        const target = document.getElementById(\n            button.dataset.target\n        );\n        const panel = target.querySelector(\n            \'.diagnostics-panel\'\n        );\n\n        const actionLabels = {\n            remove_blackhole: \'Проверить снятие blackhole\',\n            remove_sticky: \'Удалить sticky MAC\',\n            remove_lockdown: \'Тест: удалить lockdown MAC\',\n            recover_blackhole: \'Восстановить MAC и вернуть lockdown\',\n            recover_port_security: \'Восстановить порт после Port Security\',\n            relearn_sticky: \'Переобучить sticky на порту\',\n            extreme_phase1: \'outlook end\',\n            extreme_phase2: \'PHASE 2\',\n            extreme_restart: \'Перезапустить порт\',\n            cisco_portsec: \'outlook end\',\n            huawei_phase1: \'outlook end\',\n            huawei_phase2: \'PHASE 2\'\n        };\n\n        const actionLabel = (\n            actionLabels[button.dataset.action]\n            || button.dataset.action\n        );\n\n        // PORTSEC DIRECT R3: user click starts the existing precheck.\n\n        target.hidden = false;\n        panel.className = \'diagnostics-panel loading\';\n        panel.textContent = (\n            \'Выполняется повторная read-only SSH-проверка. \'\n            + \'Команды изменения пока не выполняются...\'\n        );\n        const siblings = Array.from(document.querySelectorAll(\'.action-row\')).filter(b => b.dataset.target === button.dataset.target && !b.disabled);\n        siblings.forEach(b => b.disabled = true);\n\n        try {\n            const precheckResponse = await fetch(\n                \'/api/port-action-dry-run\',\n                {\n                    method: \'POST\',\n                    headers: {\n                        \'Content-Type\': \'application/json\'\n                    },\n                    body: JSON.stringify({\n                        action_id: button.dataset.action,\n                        token: button.dataset.token\n                    })\n                }\n            );\n\n            const precheck = await precheckResponse.json();\n\n            if (!precheckResponse.ok || !precheck.ok) {\n                throw new Error(\n                    precheck.error\n                    || \'Повторная проверка не выполнена\'\n                );\n            }\n\n            const precheckLines = [\n                \'LIVE PRECHECK — КОМАНДЫ ИЗМЕНЕНИЯ НЕ ВЫПОЛНЯЛИСЬ\',\n                \'\',\n                \'Действие: \' + precheck.action_label,\n                \'Коммутатор: \' + precheck.switch,\n                \'IP: \' + precheck.host,\n                \'Vendor: \' + precheck.vendor,\n                \'Порт: \' + precheck.port,\n                \'MAC: \' + precheck.mac,\n                \'VLAN: \' + (precheck.entry_type === \'violation\' ? \'— (из журнала)\' : precheck.vlan),\n                \'Имя VLAN: \' + (precheck.vlan_name || \'—\'),\n                \'Тип записи: \' + precheck.entry_type\n            ];\n\n            if (precheck.warning) {\n                precheckLines.push(\'\', \'ВНИМАНИЕ: \' + precheck.warning);\n            }\n\n            if (\n                Array.isArray(precheck.planned_commands)\n                && precheck.planned_commands.length\n            ) {\n                precheckLines.push(\'\', \'ПЛАН:\');\n                precheck.planned_commands.forEach((command, index) => {\n                    precheckLines.push(\n                        (index + 1) + \'. \' + command\n                    );\n                });\n            }\n\n            precheckLines.push(\'\', precheck.message);\n            panel.className = \'diagnostics-panel\';\n            panel.textContent = precheckLines.join(\'\\n\');\n\n            if (!precheck.execution_token) {\n                return;\n            }\n\n            let confirmationText = \'\';\n            let loadingText = \'\';\n\n            if (button.dataset.action === \'cisco_portsec\') {\n                const ciscoViolation = precheck.entry_type === \'violation\';\n                confirmationText = ciscoViolation\n                    ? (\n                        \'CISCO PORT SECURITY VIOLATION — ПРОВЕРКА ГОТОВА.\\n\\n\'\n                        + precheck.switch + \' / порт \' + precheck.port + \'\\n\'\n                        + \'MAC: \' + precheck.mac + \'\\n\\n\'\n                        + \'Повторно подтверждено PSECURE_VIOLATION в журнале Cisco.\\n\'\n                        + \'Будет выполнено:\\n\'\n                        + \'show logging | include <MAC suffix>\\n\'\n                        + \'show running-config interface <порт>\\n\'\n                        + \'show interfaces <порт> switchport\\n\'\n                        + \'clear port-security sticky interface <порт>\\n\'\n                        + \'write memory\\n\\n\'\n                        + \'Очищается sticky-таблица этого физического порта. Старые строки show logging не удаляются.\\n\\n\'\n                        + \'ВЫПОЛНИТЬ?\'\n                    )\n                    : (\n                        \'CISCO PORT SECURITY — ПРОВЕРКА ГОТОВА.\\n\\n\'\n                        + precheck.switch + \' / порт \' + precheck.port + \'\\n\\n\'\n                        + \'Будет выполнено:\\n\'\n                        + \'show port-security address | include <MAC>\\n\'\n                        + \'show running-config interface <порт>\\n\'\n                        + \'show interfaces <порт> switchport\\n\'\n                        + \'clear port-security sticky interface <порт>\\n\'\n                        + \'write memory\\n\\n\'\n                        + \'Bounce и ожидание переобучения НЕ выполняются. После save — немедленный read-only post-check.\\n\\n\'\n                        + \'ВЫПОЛНИТЬ?\'\n                    );\n                loadingText = ciscoViolation\n                    ? (\n                        \'Cisco: PSECURE_VIOLATION подтверждён → clear sticky на порту → write memory. \'\n                        + \'Не закрывайте страницу...\'\n                    )\n                    : (\n                        \'Cisco: найти SecureSticky → clear sticky на порту → write memory. \'\n                        + \'Не закрывайте страницу...\'\n                    );\n            } else if (button.dataset.action === \'huawei_phase1\') {\n                confirmationText = (\n                    \'HUAWEI PHASE 1 — ПРОВЕРКА ГОТОВА.\\n\\n\'\n                    + precheck.switch + \' / порт \' + precheck.port + \'\\n\\n\'\n                    + \'Будет выполнено:\\n\'\n                    + \'system-view\\n\'\n                    + \'проверка конфигурации порта\\n\'\n                    + \'undo mac-address sticky <порт>\\n\'\n                    + \'проверка, что sticky исчез\\n\\n\'\n                    + \'SAVE НЕ выполняется. После успеха нажми PHASE 2.\\n\\n\'\n                    + \'ВЫПОЛНИТЬ PHASE 1?\'\n                );\n                loadingText = (\n                    \'outlook end (Huawei): system-view → очистка sticky → verify → Ctrl+Z → save. \'\n                    + \'Не закрывайте страницу...\'\n                );\n            } else if (button.dataset.action === \'huawei_phase2\') {\n                confirmationText = (\n                    \'HUAWEI PHASE 2 — ПРОВЕРКА ГОТОВА.\\n\\n\'\n                    + precheck.switch + \' / порт \' + precheck.port + \'\\n\\n\'\n                    + \'PHASE 1 подтверждён, sticky отсутствует.\\n\'\n                    + \'Будет выполнен выход в user-view, затем save и финальный post-check.\\n\\n\'\n                    + \'ВЫПОЛНИТЬ PHASE 2?\'\n                );\n                loadingText = (\n                    \'Huawei PHASE 2: user-view → save → финальный verify. \'\n                    + \'Не закрывайте страницу...\'\n                );\n            } else if (button.dataset.action === \'extreme_phase1\') {\n                const phaseVlans = Array.isArray(precheck.phase_vlans)\n                    ? precheck.phase_vlans.join(\', \')\n                    : \'—\';\n                const phaseMacs = Array.isArray(precheck.phase_macs)\n                    ? precheck.phase_macs.join(\', \')\n                    : \'—\';\n                confirmationText = (\n                    \'PHASE 1 — ПРОВЕРКА УСПЕШНА.\\n\\n\'\n                    + precheck.switch + \' / порт \' + precheck.port + \'\\n\'\n                    + \'MAC на порту: \' + phaseMacs + \'\\n\'\n                    + \'VLAN: \' + phaseVlans + \'\\n\\n\'\n                    + \'Будет выполнен unlock-learning на этих VLAN.\\n\'\n                    + \'Save, bounce и ожидание НЕ выполняются. После unlock-learning — read-only show fdb port.\\n\'\n                    + \'После этого дождись нужного состояния и нажми PHASE 2.\\n\\n\'\n                    + \'ВЫПОЛНИТЬ PHASE 1?\'\n                );\n                loadingText = (\n                    \'PHASE 1: show fdb → unlock-learning. Не закрывайте страницу...\'\n                );\n            } else if (button.dataset.action === \'extreme_phase2\') {\n                const phaseVlans = Array.isArray(precheck.phase_vlans)\n                    ? precheck.phase_vlans.join(\', \')\n                    : \'—\';\n                confirmationText = (\n                    \'PHASE 2 — ПРОВЕРКА УСПЕШНА.\\n\\n\'\n                    + precheck.switch + \' / порт \' + precheck.port + \'\\n\'\n                    + \'VLAN из PHASE 1: \' + phaseVlans + \'\\n\\n\'\n                    + \'Будет выполнен lock-learning на VLAN PHASE 1, затем save.\\n\'\n                    + \'После save будет выполнен read-only show fdb port.\\n\\n\'\n                    + \'ВЫПОЛНИТЬ PHASE 2?\'\n                );\n                loadingText = (\n                    \'PHASE 2: show fdb port → lock-learning → save. \'\n                    + \'Не закрывайте страницу...\'\n                );\n            } else if (button.dataset.action === \'extreme_restart\') {\n                confirmationText = \'Перезапустить порт \' + precheck.port + \' / \' + precheck.switch + \'?\';\n                loadingText = \'\';\n            } else if (button.dataset.action === \'recover_blackhole\') {\n                confirmationText = (\n                    \'ПРОВЕРКА УСПЕШНА.\\n\\n\'\n                    + \'Будет восстановлен точный Extreme Blackhole MAC:\\n\'\n                    + precheck.switch + \' / порт \' + precheck.port + \'\\n\'\n                    + precheck.mac + \' / VLAN \' + precheck.vlan + \'\\n\\n\'\n                    + \'Целевой VLAN временно перейдёт в unlock-learning.\\n\'\n                    + \'Физический порт будет отключён на 3 секунды и включён.\\n\'\n                    + \'Телефон и компьютер на этом порту временно потеряют связь.\\n\'\n                    + \'PoE отключаться не будет.\\n\'\n                    + \'Затем MAC должен обучиться заново, lockdown вернётся.\\n\'\n                    + \'Save выполняется только после полной проверки.\\n\\n\'\n                    + \'ВЫПОЛНИТЬ ВОССТАНОВЛЕНИЕ?\'\n                );\n                loadingText = (\n                    \'Восстановление MAC: unlock-learning → bounce порта → \'\n                    + \'ожидание MAC → lock-learning → verify → save. \'\n                    + \'Не закрывайте страницу...\'\n                );\n            } else if (button.dataset.action === \'remove_lockdown\') {\n                confirmationText = (\n                    \'ПРОВЕРКА УСПЕШНА.\\n\\n\'\n                    + \'ТЕСТ PORT SECURITY: будет удалена выбранная \'\n                    + \'lockdown-запись:\\n\'\n                    + precheck.switch + \' / \' + precheck.port + \'\\n\'\n                    + precheck.mac + \' / VLAN \' + precheck.vlan + \'\\n\\n\'\n                    + \'Активный MAC может сразу попасть в Blackhole.\\n\'\n                    + \'После проверки конфигурация будет сохранена.\\n\\n\'\n                    + \'ВЫПОЛНИТЬ ТЕСТ?\'\n                );\n                loadingText = (\n                    \'Выполняется тестовое удаление lockdown MAC. \'\n                    + \'Не закрывайте страницу...\'\n                );\n            } else if (button.dataset.action === \'relearn_sticky\') {\n                const stickyCount = Array.isArray(precheck.sticky_before)\n                    ? precheck.sticky_before.length\n                    : 0;\n                if (precheck.vendor === \'huawei\') {\n                    confirmationText = (\n                        \'ПРОВЕРКА УСПЕШНА.\\n\\n\'\n                        + \'Будут очищены ВСЕ sticky MAC только на порту:\\n\'\n                        + precheck.switch + \' / \' + precheck.port + \'\\n\'\n                        + \'Текущих sticky-записей: \' + stickyCount + \'\\n\\n\'\n                        + \'Команда: \'\n                        + (precheck.planned_clear_command || \'undo mac-address sticky <port>\')\n                        + \'\\n\'\n                        + \'Port Security и sticky-функция НЕ отключаются.\\n\'\n                        + \'Перезапуск порта не выполняется.\\n\'\n                        + \'PortSec ждёт целевой sticky до 45 секунд.\\n\'\n                        + \'save выполняется только после Ctrl+Z и подтверждённого user-view.\\n\'\n                        + \'Rollback старых sticky возможен только ДО успешного verify.\\n\'\n                        + \'Проверок на ядре нет.\\n\\n\'\n                        + \'ВЫПОЛНИТЬ ПЕРЕОБУЧЕНИЕ STICKY?\'\n                    );\n                    loadingText = (\n                        \'Huawei sticky relearn: system-view → очистка sticky на порту → \'\n                        + \'ожидание целевого MAC → verify → Ctrl+Z → save → \'\n                        + \'system-view post-check → Ctrl+Z. Не закрывайте страницу...\'\n                    );\n                } else {\n                    const bounceText = precheck.bounce_required\n                        ? \'Порт Secure-shutdown: после clear будет выполнен \'\n                            + \'shutdown → no shutdown.\\n\'\n                        : \'Порт Secure-up: shutdown/no shutdown не требуется.\\n\';\n                    confirmationText = (\n                        \'ПРОВЕРКА УСПЕШНА.\\n\\n\'\n                        + \'Будут очищены ВСЕ sticky MAC на порту:\\n\'\n                        + precheck.switch + \' / \' + precheck.port + \'\\n\'\n                        + \'Текущих SecureSticky-записей: \' + stickyCount + \'\\n\'\n                        + \'Port Status: \' + (precheck.port_status || \'—\') + \'\\n\\n\'\n                        + \'Команда: \' + (precheck.planned_clear_command || \'clear sticky\') + \'\\n\'\n                        + bounceText\n                        + \'PortSec подождёт новое SecureSticky до 21 секунды.\\n\'\n                        + \'write memory будет выполнен ТОЛЬКО после проверки.\\n\'\n                        + \'При неудаче старые sticky-строки будут возвращены \'\n                        + \'в running-config без write memory.\\n\\n\'\n                        + \'ВЫПОЛНИТЬ ПЕРЕОБУЧЕНИЕ STICKY?\'\n                    );\n                    loadingText = (\n                        \'Cisco sticky relearn: clear\'\n                        + (precheck.bounce_required ? \' → shutdown/no shutdown\' : \'\')\n                        + \' → ожидание SecureSticky → проверка → write memory \'\n                        + \'→ post-check. Не закрывайте страницу...\'\n                    );\n                }\n            } else if (button.dataset.action === \'recover_port_security\') {\n                confirmationText = (\n                    \'ПРОВЕРКА УСПЕШНА.\\n\\n\'\n                    + \'Будет восстановлен Cisco Port Security на порту:\\n\'\n                    + precheck.switch + \' / \' + precheck.port + \'\\n\\n\'\n                    + \'Будет выполнено: shutdown → no shutdown.\\n\'\n                    + \'Sticky MAC и политика Port Security не удаляются.\\n\'\n                    + \'write memory не выполняется.\\n\\n\'\n                    + \'ВЫПОЛНИТЬ ВОССТАНОВЛЕНИЕ ПОРТА?\'\n                );\n                loadingText = (\n                    \'Восстановление Cisco Port Security: shutdown → \'\n                    + \'no shutdown → read-only post-check. \'\n                    + \'Не закрывайте страницу...\'\n                );\n            } else {\n                confirmationText = (\n                    \'ПРОВЕРКА УСПЕШНА.\\n\\n\'\n                    + \'Будет удалена только выбранная sticky-привязка:\\n\'\n                    + precheck.switch + \' / \' + precheck.port + \'\\n\'\n                    + precheck.mac + \' / VLAN \' + precheck.vlan + \'\\n\\n\'\n                    + \'После проверки результата конфигурация будет сохранена.\\n\\n\'\n                    + \'ВЫПОЛНИТЬ УДАЛЕНИЕ?\'\n                );\n                loadingText = (\n                    \'Выполняется точечное удаление sticky MAC. \'\n                    + \'Не закрывайте страницу...\'\n                );\n            }\n\n            // PORTSEC DIRECT R3: existing execution token gates the write.\n\n            panel.className = \'diagnostics-panel loading\';\n            panel.textContent = loadingText + (precheck.warning ? \'\\n\\nВНИМАНИЕ: \' + precheck.warning : \'\');\n\n            const executeResponse = await fetch(\n                \'/api/port-action-execute\',\n                {\n                    method: \'POST\',\n                    headers: {\n                        \'Content-Type\': \'application/json\'\n                    },\n                    body: JSON.stringify({\n                        execution_token: precheck.execution_token\n                    })\n                }\n            );\n\n            const executed = await executeResponse.json();\n\n            if (!executeResponse.ok || !executed.ok) {\n                const failureLines = [\n                    executed.error || \'Действие не завершено\'\n                ];\n                if (executed.status) {\n                    failureLines.push(\'\', \'STATUS: \' + executed.status);\n                }\n                if (executed.state_uncertain) {\n                    failureLines.push(\n                        \'STATE UNCERTAIN: команда могла быть принята устройством до обрыва SSH.\'\n                    );\n                }\n                if (executed.stages) {\n                    failureLines.push(\'\', \'ЭТАПЫ:\');\n                    [\'PRECHECK\', \'CHANGE\', \'SAVE\', \'VERIFY\'].forEach((stageName) => {\n                        const stage = executed.stages[stageName];\n                        if (stage) {\n                            failureLines.push(\n                                stageName + \': \' + stage.status\n                                + (stage.note ? \' — \' + stage.note : \'\')\n                            );\n                        }\n                    });\n                }\n                throw new Error(failureLines.join(\'\\n\'));\n            }\n\n            let successTitle = \'ВЫПОЛНЕНО — STICKY MAC УДАЛЁН\';\n            if (executed.action_id === \'cisco_portsec\') {\n                successTitle = \'outlook end (CISCO) — ВЫПОЛНЕНО\';\n            } else if (executed.action_id === \'huawei_phase1\') {\n                successTitle = executed.saved ? \'outlook end (HUAWEI) — ВЫПОЛНЕНО И СОХРАНЕНО\' : \'outlook end (HUAWEI) — STICKY ОЧИЩЕН\';\n            } else if (executed.action_id === \'huawei_phase2\') {\n                successTitle = \'HUAWEI PHASE 2 — SAVE ВЫПОЛНЕН\';\n            } else if (executed.action_id === \'extreme_phase1\') {\n                successTitle = \'PHASE 1 — UNLOCK-LEARNING ВЫПОЛНЕН\';\n            } else if (executed.action_id === \'extreme_phase2\') {\n                successTitle = \'PHASE 2 — LOCK-LEARNING + SAVE ВЫПОЛНЕН\';\n            } else if (executed.action_id === \'extreme_restart\') {\n                successTitle = \'Перезапуск порта выполнен\';\n            } else if (executed.action_id === \'remove_lockdown\') {\n                successTitle = \'ВЫПОЛНЕНО — LOCKDOWN MAC УДАЛЁН\';\n            } else if (executed.action_id === \'recover_blackhole\') {\n                successTitle = (\n                    \'ВЫПОЛНЕНО — MAC ВОССТАНОВЛЕН, LOCKDOWN ВОЗВРАЩЁН\'\n                );\n            } else if (executed.action_id === \'recover_port_security\') {\n                successTitle = \'ВЫПОЛНЕНО — PORT SECURITY ВОССТАНОВЛЕН\';\n            } else if (executed.action_id === \'relearn_sticky\') {\n                successTitle = \'ВЫПОЛНЕНО — STICKY ПЕРЕОБУЧЕН\';\n            }\n\n            const successLines = [\n                successTitle,\n                \'\',\n                \'Коммутатор: \' + executed.switch,\n                \'IP: \' + executed.host,\n                \'Порт: \' + executed.port,\n                \'MAC: \' + executed.mac,\n                \'VLAN: \' + executed.vlan,\n                \'\'\n            ];\n\n            if (executed.action_id === \'cisco_portsec\') {\n                successLines.push(\n                    \'SecureSticky MAC: найден на указанном порту\',\n                    \'clear port-security sticky interface: выполнен\',\n                    \'write memory: выполнен\',\n                    \'Bounce / ожидание: не выполнялись; read-only post-check: см. VERIFY\'\n                );\n            } else if (executed.action_id === \'huawei_phase1\') {\n                successLines.push(\n                    \'undo mac-address sticky: выполнен для физического порта\',\n                    executed.saved ? \'Save: выполнен\' : \'Save: НЕ выполнялся\',\n                    \'Read-only post-check: см. VERIFY\'\n                );\n            } else if (executed.action_id === \'huawei_phase2\') {\n                successLines.push(\n                    \'PHASE 1: подтверждён\',\n                    \'Выход в user-view: выполнен\',\n                    \'Save: выполнен\',\n                    \'Read-only post-check: см. VERIFY\'\n                );\n            } else if (executed.action_id === \'extreme_phase1\') {\n                successLines.push(\n                    \'MAC на порту: \' + (Array.isArray(executed.phase_macs) ? executed.phase_macs.join(\', \') : \'—\'),\n                    \'VLAN: \' + (Array.isArray(executed.phase_vlans) ? executed.phase_vlans.join(\', \') : \'—\'),\n                    \'unlock-learning: выполнен\',\n                    \'Save: не выполнялся\',\n                    \'Read-only post-check: см. VERIFY; состояние: ожидание PHASE 2\'\n                );\n            } else if (executed.action_id === \'extreme_phase2\') {\n                successLines.push(\n                    \'VLAN: \' + (Array.isArray(executed.phase_vlans) ? executed.phase_vlans.join(\', \') : \'—\'),\n                    \'lock-learning: выполнен\',\n                    \'Save: выполнен\',\n                    \'Read-only post-check: см. VERIFY\'\n                );\n            } else if (executed.action_id === \'extreme_restart\') {\n                successLines.push(\'Порт включён; save не выполнялся\');\n            } else if (executed.action_id === \'recover_port_security\') {\n                successLines.push(\n                    \'Bounce интерфейса: успешно\',\n                    \'Сохранение конфигурации: не требуется\',\n                    \'Повторный post-check: успешно\',\n                    \'Port Status: \' + (executed.final_port_status || \'—\')\n                );\n            } else if (executed.action_id === \'relearn_sticky\') {\n                if (executed.vendor === \'huawei\') {\n                    successLines.push(\n                        \'Очистка sticky на порту: успешно\',\n                        \'Перезапуск порта: не выполнялся\',\n                        \'Подтверждено sticky MAC: \' + executed.relearned_count,\n                        \'Сохранение конфигурации: успешно\',\n                        \'Локальный post-check: успешно\'\n                    );\n                } else {\n                    successLines.push(\n                        \'Clear sticky: успешно\',\n                        \'Перезапуск порта: \' + (executed.port_bounced ? \'выполнен\' : \'не требовался\'),\n                        \'Подтверждено SecureSticky: \' + executed.relearned_count,\n                        \'Сохранение конфигурации: успешно\',\n                        \'Повторный post-check: успешно\',\n                        \'Port Status: \' + (executed.final_port_status || \'—\')\n                    );\n                }\n                if (Array.isArray(executed.learned_macs) && executed.learned_macs.length) {\n                    successLines.push(\'Новые MAC: \' + executed.learned_macs.join(\', \'));\n                }\n                if (Array.isArray(executed.removed_macs) && executed.removed_macs.length) {\n                    successLines.push(\'Ушедшие MAC: \' + executed.removed_macs.join(\', \'));\n                }\n            } else {\n                successLines.push(\n                    \'Проверка до save: успешно\',\n                    \'Сохранение конфигурации: успешно\',\n                    \'Повторный post-check: успешно\'\n                );\n            }\n\n            if (executed.action_id === \'recover_blackhole\') {\n                successLines.push(\n                    \'Bounce физического порта: успешно\',\n                    \'Lockdown возвращён: успешно\'\n                );\n            }\n\n            if (executed.stages) {\n                successLines.push(\'\', \'ЭТАПЫ:\');\n                [\'PRECHECK\', \'CHANGE\', \'SAVE\', \'VERIFY\'].forEach((stageName) => {\n                    const stage = executed.stages[stageName];\n                    if (stage) {\n                        successLines.push(\n                            stageName + \': \' + stage.status\n                            + (stage.note ? \' — \' + stage.note : \'\')\n                        );\n                    }\n                });\n            }\n            if (executed.verify_warning) {\n                successLines.push(\'\', \'VERIFY WARNING: \' + executed.verify_warning);\n            }\n            successLines.push(\'\', executed.message);\n            panel.className = executed.verify_warning ? \'diagnostics-panel warn\' : \'diagnostics-panel\';\n            panel.textContent = successLines.join(\'\\n\');\n        } catch (error) {\n            panel.className = \'diagnostics-panel bad\';\n            panel.textContent = error.message;\n        } finally {\n            siblings.forEach(b => b.disabled = false);\n        }\n    });\n});\n\n</script>\n\n<!-- PORTSEC_CYBERPUNK_UI_V1_JS -->\n<script>\n(function () {\n    "use strict";\n\n    function makeButton(label, name) {\n        var button = document.createElement("button");\n        button.type = "button";\n        button.className = "cyber-ui-button";\n        button.textContent = label;\n        button.setAttribute("data-cyber-toggle", name);\n        return button;\n    }\n\n    function setToggle(button, className) {\n        var enabled = document.body.classList.toggle(className);\n        button.classList.toggle("active", enabled);\n        try {\n            localStorage.setItem(\n                "portsec-cyber-" + className,\n                enabled ? "1" : "0"\n            );\n        } catch (error) {\n            return;\n        }\n    }\n\n    function restoreToggle(button, className, enabledByDefault) {\n        var enabled = enabledByDefault;\n        try {\n            var saved = localStorage.getItem(\n                "portsec-cyber-" + className\n            );\n            if (saved !== null) {\n                enabled = saved === "1";\n            }\n        } catch (error) {\n            enabled = enabledByDefault;\n        }\n\n        document.body.classList.toggle(className, enabled);\n        button.classList.toggle("active", enabled);\n    }\n\n    function classifyButtons() {\n        var buttons = document.querySelectorAll("button");\n\n        buttons.forEach(function (button) {\n            if (button.classList.contains("cyber-ui-button")) {\n                return;\n            }\n\n            var label = (button.textContent || "")\n                .trim()\n                .toLowerCase();\n\n            if (label.indexOf("найти") !== -1) {\n                button.classList.add("cyber-search-button");\n            } else if (label.indexOf("восстановить порт") !== -1) {\n                button.classList.add("cyber-action-sticky");\n            } else if (label.indexOf("sticky") !== -1) {\n                button.classList.add("cyber-action-sticky");\n            } else if (label.indexOf("lockdown") !== -1) {\n                button.classList.add("cyber-action-lockdown");\n            } else if (label.indexOf("blackhole") !== -1) {\n                button.classList.add("cyber-action-blackhole");\n            } else if (\n                label.indexOf("отмена") !== -1 ||\n                label.indexOf("закрыть") !== -1\n            ) {\n                button.classList.add("cyber-action-cancel");\n            } else if (\n                label.indexOf("удал") !== -1 ||\n                label.indexOf("выполн") !== -1 ||\n                label.indexOf("подтверд") !== -1\n            ) {\n                button.classList.add("cyber-action-danger");\n            }\n        });\n    }\n\n    function classifyRows() {\n        var rows = document.querySelectorAll("tbody tr");\n\n        rows.forEach(function (row) {\n            var text = (row.textContent || "").toLowerCase();\n\n            if (\n                text.indexOf("2960") !== -1 ||\n                text.indexOf("cisco") !== -1\n            ) {\n                row.classList.add("cyber-vendor-cisco");\n            }\n\n            if (\n                text.indexOf("s5720") !== -1 ||\n                text.indexOf("huawei") !== -1\n            ) {\n                row.classList.add("cyber-vendor-huawei");\n            }\n\n            if (\n                text.indexOf("e430") !== -1 ||\n                text.indexOf("extreme") !== -1\n            ) {\n                row.classList.add("cyber-vendor-extreme");\n            }\n\n            if (text.indexOf("blackhole") !== -1) {\n                row.classList.add("cyber-row-blackhole");\n            }\n\n            if (text.indexOf("lockdown") !== -1) {\n                row.classList.add("cyber-row-lockdown");\n            }\n\n            if (text.indexOf("sticky") !== -1) {\n                row.classList.add("cyber-row-sticky");\n            }\n        });\n    }\n\n    function addStatusStrip(card) {\n        var status = document.createElement("div");\n        status.className = "cyber-status-strip";\n        status.innerHTML =\n            "<span class=\\"cyber-chip live\\">SYSTEM ONLINE</span>" +\n            "<span class=\\"cyber-chip\\">actions-6</span>" +\n            "<span class=\\"cyber-chip cisco\\">CISCO</span>" +\n            "<span class=\\"cyber-chip huawei\\">HUAWEI</span>" +\n            "<span class=\\"cyber-chip extreme\\">EXTREME</span>" +\n            "<span class=\\"cyber-chip\\">SIGNED ACTION TOKENS</span>";\n\n        var form = card.querySelector("form");\n        if (form) {\n            card.insertBefore(status, form);\n        } else {\n            card.appendChild(status);\n        }\n    }\n\n    function addCommandBar(card) {\n        var bar = document.createElement("div");\n        bar.className = "cyber-command-bar";\n\n        var brand = document.createElement("div");\n        brand.className = "cyber-brand";\n        brand.innerHTML =\n            "<div class=\\"cyber-brand-mark\\">PS</div>" +\n            "<div class=\\"cyber-brand-copy\\">" +\n            "<strong>PORTSEC // ASTRA</strong>" +\n            "<span>ANSIBLE NETWORK OPERATIONS CONSOLE</span>" +\n            "</div>";\n\n        var controls = document.createElement("div");\n        controls.className = "cyber-controls";\n\n        var toxic = makeButton("TOXIC", "toxic");\n        var ultraviolet = makeButton("UV MODE", "uv");\n        var scanlines = makeButton("SCANLINES", "scanlines");\n        var compact = makeButton("COMPACT", "compact");\n        var pulse = makeButton("PULSE", "pulse");\n\n        controls.appendChild(toxic);\n        controls.appendChild(ultraviolet);\n        controls.appendChild(scanlines);\n        controls.appendChild(compact);\n        controls.appendChild(pulse);\n\n        bar.appendChild(brand);\n        bar.appendChild(controls);\n        card.insertBefore(bar, card.firstChild);\n\n        toxic.addEventListener("click", function () {\n            document.body.classList.remove("cyber-uv");\n            ultraviolet.classList.remove("active");\n            try {\n                localStorage.setItem("portsec-cyber-cyber-uv", "0");\n            } catch (error) {\n                return;\n            }\n            document.body.classList.add("cyber-toxic");\n            toxic.classList.add("active");\n        });\n\n        ultraviolet.addEventListener("click", function () {\n            document.body.classList.remove("cyber-toxic");\n            toxic.classList.remove("active");\n            try {\n                localStorage.setItem(\n                    "portsec-cyber-cyber-toxic",\n                    "0"\n                );\n            } catch (error) {\n                return;\n            }\n            document.body.classList.add("cyber-uv");\n            ultraviolet.classList.add("active");\n        });\n\n        scanlines.addEventListener("click", function () {\n            setToggle(scanlines, "cyber-scanlines");\n        });\n\n        compact.addEventListener("click", function () {\n            setToggle(compact, "cyber-compact");\n        });\n\n        pulse.addEventListener("click", function () {\n            setToggle(pulse, "cyber-no-pulse");\n        });\n\n        restoreToggle(\n            scanlines,\n            "cyber-scanlines",\n            true\n        );\n        restoreToggle(\n            compact,\n            "cyber-compact",\n            false\n        );\n        restoreToggle(\n            pulse,\n            "cyber-no-pulse",\n            false\n        );\n\n        var uvSaved = null;\n        try {\n            uvSaved = localStorage.getItem(\n                "portsec-cyber-cyber-uv"\n            );\n        } catch (error) {\n            uvSaved = null;\n        }\n\n        if (uvSaved === "1") {\n            document.body.classList.add("cyber-uv");\n            ultraviolet.classList.add("active");\n        } else {\n            document.body.classList.add("cyber-toxic");\n            toxic.classList.add("active");\n        }\n    }\n\n    function installTheme() {\n        document.body.classList.add("portsec-cyber");\n\n        var card = document.querySelector(".card");\n        if (!card) {\n            return;\n        }\n\n        addCommandBar(card);\n        addStatusStrip(card);\n        classifyButtons();\n        classifyRows();\n\n        var observer = new MutationObserver(function () {\n            classifyButtons();\n            classifyRows();\n        });\n\n        observer.observe(card, {\n            childList: true,\n            subtree: true\n        });\n    }\n\n    if (document.readyState === "loading") {\n        document.addEventListener(\n            "DOMContentLoaded",\n            installTheme\n        );\n    } else {\n        installTheme();\n    }\n}());\n</script>\n\n\n<!-- PORTSEC_CYBERPUNK_UI_V2_JS -->\n<script>\n(function () {\n    "use strict";\n\n    function normalizedText(element) {\n        return (element.textContent || "")\n            .replace(/\\s+/g, " ")\n            .trim()\n            .toLowerCase();\n    }\n\n    function removeBackendCaption(card) {\n        var candidates = card.querySelectorAll(\n            ".subtitle, p, div, span, small"\n        );\n\n        candidates.forEach(function (element) {\n            if (element.children.length !== 0) {\n                return;\n            }\n\n            var value = normalizedText(element);\n\n            if (\n                value === "backend actions-6-extreme-lockdown" ||\n                value === "backend: actions-6-extreme-lockdown"\n            ) {\n                element.remove();\n            }\n        });\n    }\n\n    function keepOnlyRequiredChips(card) {\n        var strip = card.querySelector(".cyber-status-strip");\n\n        if (!strip) {\n            return;\n        }\n\n        var keep = {\n            "actions-6": true,\n            "signed action tokens": true\n        };\n\n        Array.prototype.slice.call(\n            strip.querySelectorAll(".cyber-chip")\n        ).forEach(function (chip) {\n            if (!keep[normalizedText(chip)]) {\n                chip.remove();\n            }\n        });\n    }\n\n    function removeUnusedControls(card) {\n        [\n            "scanlines",\n            "compact",\n            "pulse"\n        ].forEach(function (name) {\n            var button = card.querySelector(\n                \'[data-cyber-toggle="\' + name + \'"]\'\n            );\n\n            if (button) {\n                button.remove();\n            }\n        });\n\n        document.body.classList.remove(\n            "cyber-scanlines",\n            "cyber-compact",\n            "cyber-no-pulse"\n        );\n\n        [\n            "portsec-cyber-cyber-scanlines",\n            "portsec-cyber-cyber-compact",\n            "portsec-cyber-cyber-no-pulse"\n        ].forEach(function (key) {\n            try {\n                localStorage.removeItem(key);\n            } catch (error) {\n                return;\n            }\n        });\n    }\n\n    function refineLabels(card) {\n        var chips = card.querySelectorAll(".cyber-chip");\n\n        chips.forEach(function (chip) {\n            var value = normalizedText(chip);\n\n            if (value === "actions-6") {\n                chip.textContent = "ACTIONS-6";\n            }\n\n            if (value === "signed action tokens") {\n                chip.textContent = "SIGNED ACTION TOKENS";\n            }\n        });\n    }\n\n    function applyV2() {\n        var card = document.querySelector(".card");\n\n        if (!card) {\n            return;\n        }\n\n        removeBackendCaption(card);\n        keepOnlyRequiredChips(card);\n        removeUnusedControls(card);\n        refineLabels(card);\n\n        document.body.classList.add(\n            "portsec-cyber-clarity-v2"\n        );\n    }\n\n    if (document.readyState === "loading") {\n        document.addEventListener(\n            "DOMContentLoaded",\n            applyV2\n        );\n    } else {\n        window.setTimeout(applyV2, 0);\n    }\n}());\n</script>\n\n\n\n<!-- ACTIONS-15: force UV-only mode -->\n<script>\n(function () {\n    "use strict";\n\n    function forceUvOnly() {\n        document.body.classList.remove("cyber-toxic");\n        document.body.classList.add("cyber-uv");\n\n        var toxic = document.querySelector(\n            \'[data-cyber-toggle="toxic"]\'\n        );\n        if (toxic) {\n            toxic.remove();\n        }\n\n        var ultraviolet = document.querySelector(\n            \'[data-cyber-toggle="uv"]\'\n        );\n        if (ultraviolet) {\n            ultraviolet.classList.add("active");\n            ultraviolet.setAttribute("aria-pressed", "true");\n        }\n\n        try {\n            localStorage.removeItem("portsec-cyber-cyber-toxic");\n            localStorage.setItem("portsec-cyber-cyber-uv", "1");\n        } catch (error) {\n            return;\n        }\n    }\n\n    if (document.readyState === "loading") {\n        document.addEventListener("DOMContentLoaded", forceUvOnly);\n    } else {\n        forceUvOnly();\n    }\n}());\n</script>\n\n<!-- ICE_SHIELD_R22 -->\n<style>\nhtml.ice-r22{min-height:100%;background:#041323;color-scheme:dark}\nhtml.ice-r22 body{min-height:100vh;background:#041323 url(\'/static/portsec2-ice-shield-r22/bg.webp\') center center/cover fixed no-repeat!important;color:#eaf8ff;font-family:Arial,Helvetica,sans-serif}\nhtml.ice-r22 body::before,html.ice-r22 body::after{background-image:none!important}\nhtml.ice-r22 .ice-r22-header{height:15.7vh;min-height:92px;display:flex;align-items:center;justify-content:space-between;gap:2vw;width:93%;max-width:2300px;margin:2vh auto 2.65vh;padding:0 0 0 2.1vw;box-sizing:border-box;position:relative;z-index:1}\nhtml.ice-r22 .ice-r22-brand{display:inline-flex;align-items:center;gap:1.55vw;text-decoration:none;min-width:0;background:none!important;border:0!important;box-shadow:none!important;padding:0!important}\nhtml.ice-r22 .ice-r22-brand img{height:15vh;min-height:78px;max-height:160px;width:auto;mix-blend-mode:screen;filter:drop-shadow(0 0 12px #34cfff45)}\nhtml.ice-r22 .ice-r22-brand span{font-size:clamp(29px,4.55vw,95px);font-weight:800;letter-spacing:.025em;white-space:nowrap;color:#cceaff;background:linear-gradient(180deg,#f9fdff 10%,#b1daee 48%,#76a8c9 52%,#d1efff 95%);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;filter:drop-shadow(0 2px 3px #001324)}\nhtml.ice-r22 .ice-r22-brand:hover img{filter:drop-shadow(0 0 17px #68eaff)}\nhtml.ice-r22 .ice-r22-clock{position:relative;min-width:20.9vw;padding:.7vh 1.65vw 1.2vh;text-align:center;border:1.5px solid #9de3ff;border-radius:26px 26px 19px 19px;background:linear-gradient(180deg,#3389b477 0,#062439cc 30%,#061a2cb0 72%,#11638792);box-shadow:0 0 15px #48d6ff55,inset 0 1px 5px #d7f8ff8a,inset 0 -3px 14px #3edcff77;line-height:1.1;box-sizing:border-box}\nhtml.ice-r22 .ice-r22-clock:before,html.ice-r22 .ice-r22-clock:after{content:\'\';position:absolute;left:8%;right:8%;height:2px;background:linear-gradient(90deg,transparent,#ebfdff,transparent)}\nhtml.ice-r22 .ice-r22-clock:before{top:3px}html.ice-r22 .ice-r22-clock:after{bottom:1px;box-shadow:0 0 8px #61e7ff}\nhtml.ice-r22 .ice-r22-clock small{display:block;font-size:clamp(10px,.8vw,16px);letter-spacing:.48em;padding-left:.48em;margin-bottom:.8vh;color:#e3f6ff}html.ice-r22 .ice-r22-clock time{font-size:clamp(26px,3.55vw,75px);font-variant-numeric:tabular-nums;font-weight:500;letter-spacing:.025em;color:#a6eaff;text-shadow:0 0 15px #64d9ff85;white-space:nowrap}\nhtml.ice-r22 .ice-r22-hide{display:none!important}\nhtml.ice-r22 .ice-r22-native-form,html.ice-r22 .ice-r22-empty{box-sizing:border-box;position:relative;border:1.5px solid #a4efff!important;border-radius:clamp(15px,1.8vw,35px)!important;background:url(\'/static/portsec2-ice-shield-r22/frost.webp\') left top/150px 112px no-repeat,linear-gradient(155deg,#4db8e020,#06273d28 48%,#18719c27)!important;box-shadow:0 0 20px #36cfff66,inset 0 0 21px #63dfff5e,inset 0 1px 2px #e6fcff9c!important}\nhtml.ice-r22 .ice-r22-native-form{padding:1.65vh 2.7vw 2.35vh!important;margin-bottom:2.65vh;background-color:#06294370!important}\nhtml.ice-r22 .ice-r22-native-form label{color:#eaf8ff;font-weight:700;font-size:clamp(16px,1.6vw,32px)}\nhtml.ice-r22 .ice-r22-empty{min-height:48.6vh;display:flex;align-items:center;justify-content:center;text-align:center;margin:2.65vh 0;padding:2vw;flex-direction:column;gap:4.7vh}\nhtml.ice-r22 .ice-r22-empty[hidden]{display:none!important}html.ice-r22 .ice-r22-empty p{margin:0;color:#d4edf9;font-size:clamp(19px,2.55vw,48px);font-weight:500;text-shadow:0 2px 4px #06273d}html.ice-r22 .ice-r22-ray{height:2px;width:42%;background:linear-gradient(90deg,transparent,#4adfff,#eaffff,#4adfff,transparent);box-shadow:0 0 12px #56eaff;position:relative}html.ice-r22 .ice-r22-ray:after{content:\'\';position:absolute;width:8px;height:8px;left:50%;top:-3px;background:#d9ffff;transform:rotate(45deg);box-shadow:0 0 12px #fff}\nhtml.ice-r22 .card,html.ice-r22 .panel,html.ice-r22 .result-card,html.ice-r22 .results,html.ice-r22 .table-wrap,html.ice-r22 .table-container{background:linear-gradient(155deg,#123b5480,#041c31ad)!important;border-color:#a4efff99!important;box-shadow:inset 0 0 12px #b1e6ff30,0 0 10px #02b8fa30!important}\nhtml.ice-r22 table{background:#061b30a8!important;border-color:#75b5d340!important}html.ice-r22 th{background:#16425baf!important;color:#effaff!important;border-color:#75b5d35c!important}html.ice-r22 td{border-color:#75b5d34f!important}html.ice-r22 tbody tr:hover{background:#1b638733}\nhtml.ice-r22 input:not([type=hidden]):not([type=checkbox]):not([type=radio]),html.ice-r22 select,html.ice-r22 textarea{background:#031b2cda!important;color:#eaf8ff!important;border-color:#70c4e7!important;border-radius:12px!important;box-shadow:inset 0 0 9px #65d8ff28!important}html.ice-r22 select option{background:#07283b;color:#effaff}\nhtml.ice-r22 .ice-r22-native-form input[name=mac],html.ice-r22 .ice-r22-native-form select[name=site]{min-height:44px;font-size:clamp(16px,1.5vw,28px)}\nhtml.ice-r22 button,html.ice-r22 input[type=submit],html.ice-r22 input[type=button],html.ice-r22 a.btn,html.ice-r22 a.button{background:linear-gradient(170deg,#3198c6b0,#074467dc 45%,#0b5375dd 75%,#33b8e4b0)!important;color:#fff!important;border-color:#bdf6ff!important;border-radius:12px!important;box-shadow:inset 0 0 13px #66e6ffa0,0 0 13px #37cfff65!important}html.ice-r22 button:disabled,html.ice-r22 input:disabled{opacity:.5;cursor:not-allowed}html.ice-r22 button:not(:disabled):hover,html.ice-r22 input[type=submit]:not(:disabled):hover{filter:brightness(1.15);box-shadow:inset 0 0 15px #a0edff,0 0 17px #62ddff9c!important}\nhtml.ice-r22 .ice-r22-native-form button[type=submit]{min-height:44px;font-size:clamp(16px,1.5vw,28px);font-weight:700}\nhtml.ice-r22 :is(button,input,select,a):focus-visible{outline:2px solid #c9f8ff!important;outline-offset:3px}html.ice-r22 input:focus,html.ice-r22 select:focus{border-color:#a4f5ff!important;outline:2px solid #33d8ff!important}\n@media(max-width:850px){html.ice-r22 .ice-r22-header{height:auto;min-height:80px;padding:0;flex-wrap:wrap}html.ice-r22 .ice-r22-brand img{height:82px;min-height:0}html.ice-r22 .ice-r22-brand span{font-size:clamp(23px,5vw,47px)}html.ice-r22 .ice-r22-clock{min-width:0;padding:9px 13px}html.ice-r22 .ice-r22-clock time{font-size:clamp(22px,4vw,36px)}html.ice-r22 .ice-r22-clock small{font-size:9px;letter-spacing:.22em}html.ice-r22 .ice-r22-native-form{padding:18px!important}html.ice-r22 .ice-r22-empty{min-height:42vh}}\n@media(max-width:480px){html.ice-r22 .ice-r22-header{justify-content:center}html.ice-r22 .ice-r22-brand{width:100%;justify-content:center}html.ice-r22 .ice-r22-ray{width:80%}}\n/* R22: native search bar only; native result and action markup remains untouched. */\nhtml.ice-r22 body .ice-r22-native-form,html.ice-r22 body .ice-r22-search-frame{background:url(\'/static/portsec2-ice-shield-r22/frost.webp\') left top/150px 112px no-repeat,linear-gradient(155deg,#4db8e020,#06273d28 48%,#18719c27)!important;border:1.5px solid #a4efff!important;border-radius:26px!important;box-shadow:0 0 20px #36cfff66,inset 0 0 21px #63dfff5e,inset 0 1px 2px #e6fcff9c!important;padding:clamp(16px,2.4vw,36px)!important;margin:0 0 2.65vh!important;max-width:100%;box-sizing:border-box}\nhtml.ice-r22 body .ice-r22-native-form.ice-r22-inside-frame{background:transparent!important;border:0!important;box-shadow:none!important;padding:0!important;margin:0!important}\nhtml.ice-r22 body .ice-r22-search-grid{display:grid!important;grid-template-columns:minmax(0,1.05fr) minmax(0,3.2fr) minmax(120px,.85fr)!important;gap:clamp(10px,1vw,22px)!important;align-items:end!important;width:100%!important;max-width:none!important}\nhtml.ice-r22 body .ice-r22-search-grid>.ice-r22-search-cell{min-width:0!important;width:100%!important;max-width:none!important;margin:0!important;grid-column:auto!important;grid-row:auto!important;flex:initial!important;box-sizing:border-box!important}\nhtml.ice-r22 body .ice-r22-native-form .ice-r22-search-control{box-sizing:border-box!important;width:100%!important;min-height:clamp(46px,4.2vw,64px)!important;max-width:none!important;padding:10px 16px!important;font-size:clamp(14px,1.1vw,22px)!important;border:1.5px solid #85e7ff!important;border-radius:15px!important;color:#effaff!important;background:#04243bd9!important;box-shadow:0 0 11px #36d8ff64,inset 0 0 9px #65d8ff28!important}\nhtml.ice-r22 body .ice-r22-native-form .ice-r22-submit{background:linear-gradient(150deg,#1aaad5,#075582 65%,#165c92)!important;border:1.5px solid #a7f4ff!important;box-shadow:0 0 15px #43e5ff9c,inset 0 0 13px #85efff90!important;color:#fff!important;min-height:clamp(46px,4.2vw,64px)!important;font-size:clamp(16px,1.3vw,24px)!important;font-weight:700!important;width:100%!important;border-radius:15px!important;padding:10px 18px!important;box-sizing:border-box!important;white-space:nowrap}\nhtml.ice-r22 body .ice-r22-native-form .ice-r22-search-control:focus{outline:2px solid #5aeaff!important;outline-offset:2px!important;box-shadow:0 0 13px #5aeaff!important}\nhtml.ice-r22 body .ice-r22-hide{display:none!important}\n@media(max-width:720px){html.ice-r22 body .ice-r22-search-grid{grid-template-columns:minmax(0,1fr)!important;gap:12px!important}}\n/* R22: transparent results, keep dividers and original status text. */\nhtml.ice-r22 body .ice-r22-result-surface{background:transparent!important;backdrop-filter:none!important;-webkit-backdrop-filter:none!important;box-shadow:none!important}\nhtml.ice-r22 body .ice-r22-result-surface::before,html.ice-r22 body .ice-r22-result-surface::after{background-color:transparent!important;background-image:none!important;box-shadow:none!important}\nhtml.ice-r22 body table.ice-r22-result-surface{color:#eaf8ff;text-shadow:0 1px 3px #031525}\nhtml.ice-r22 body .ice-r22-result-action{background:linear-gradient(150deg,#1aaad5,#075582 65%,#165c92)!important;border:1.5px solid #a7f4ff!important;border-radius:15px!important;box-shadow:0 0 15px #43e5ff9c,inset 0 0 13px #85efff90!important;color:#fff!important;font-weight:700!important}\nhtml.ice-r22 body .ice-r22-result-action:disabled,html.ice-r22 body .ice-r22-result-action[aria-disabled="true"]{opacity:.5;cursor:not-allowed}\n</style>\n<header id="ice-r22-header" class="ice-r22-header" data-ice-shield="R22" hidden><a class="ice-r22-brand" href=\'/\' aria-label="PORT SHIELD — на главную" title="На главную"><img src="/static/portsec2-ice-shield-r22/logo.webp" alt=""><span>PORT SHIELD</span></a><div class="ice-r22-clock" aria-label="Локальное время"><small>CHRONO CORE</small><time id="ice-r22-time">--:--:--</time></div></header>\n{% if not searched and not error %}<section id="ice-r22-empty" class="ice-r22-empty" hidden><p>Выберите объект и введите MAC</p><div class="ice-r22-ray" aria-hidden="true"></div></section>{% endif %}\n<script src="/static/portsec2-ice-shield-r22/ice-live.js" defer></script>\n<!-- PORTSEC_OUTLOOK_END_R3_JS -->\n<script id="portsec-outlook-end-chain-v1">\n(function () {\n    \'use strict\';\n\n    var ALLOWED_STEPS = {\n        extreme_phase1: true,\n        extreme_phase2: true\n    };\n    var FORBIDDEN_STEPS = {\n        extreme_restart: true\n    };\n\n    function sleepMs(ms, onTick) {\n        return new Promise(function (resolve) {\n            var remaining = Math.ceil(ms / 1000);\n            if (remaining <= 0) {\n                resolve();\n                return;\n            }\n            function tick() {\n                if (onTick) {\n                    onTick(remaining);\n                }\n                if (remaining <= 0) {\n                    resolve();\n                    return;\n                }\n                remaining -= 1;\n                window.setTimeout(tick, 1000);\n            }\n            tick();\n        });\n    }\n\n    async function readJsonSafe(response) {\n        var text = await response.text();\n        if (!text) {\n            return {};\n        }\n        try {\n            return JSON.parse(text);\n        } catch (err) {\n            throw new Error(\'HTTP \' + response.status + \': некорректный ответ сервера (не JSON)\');\n        }\n    }\n\n    function formatStages(stages) {\n        var lines = [];\n        if (!stages || typeof stages !== \'object\') {\n            return lines;\n        }\n        [\'PRECHECK\', \'CHANGE\', \'SAVE\', \'VERIFY\'].forEach(function (name) {\n            var st = stages[name];\n            if (st && st.status) {\n                lines.push(\'  \' + name + \': \' + st.status + (st.note ? \' — \' + st.note : \'\'));\n            }\n        });\n        return lines;\n    }\n\n    function formatErrorDetails(payload, fallback) {\n        var lines = [payload && payload.error ? payload.error : fallback];\n        if (payload && payload.status) {\n            lines.push(\'STATUS: \' + payload.status);\n        }\n        if (payload && payload.state_uncertain) {\n            lines.push(\'STATE UNCERTAIN: команда могла быть принята устройством до обрыва SSH.\');\n        }\n        var stageLines = formatStages(payload && payload.stages);\n        if (stageLines.length) {\n            lines.push(\'ЭТАПЫ:\');\n            stageLines.forEach(function (ln) { lines.push(ln); });\n        }\n        return lines.join(\'\\n\');\n    }\n\n    function setPanel(target, panel, cls, lines) {\n        if (target) {\n            target.hidden = false;\n        }\n        if (panel) {\n            panel.className = cls;\n            panel.textContent = lines.join(\'\\n\');\n        }\n    }\n\n    function isMissingPhase1StateError(message) {\n        var text = String(message || \'\').toLowerCase();\n        return (\n            text.indexOf(\'не зафиксирован\') !== -1 ||\n            text.indexOf(\'старше 24 часов\') !== -1 ||\n            text.indexOf(\'некорректное состояние\') !== -1 ||\n            text.indexOf(\'относится к другому порту\') !== -1 ||\n            text.indexOf(\'нет vlan\') !== -1\n        );\n    }\n\n    document.addEventListener(\'click\', async function (ev) {\n        var btn = ev.target && ev.target.closest ? ev.target.closest(\'button[data-chain]\') : null;\n        if (!btn) {\n            return;\n        }\n        ev.preventDefault();\n        ev.stopPropagation();\n        ev.stopImmediatePropagation();\n\n        if (btn.disabled || btn.dataset.chainRunning === \'1\') {\n            return;\n        }\n\n        var rawSteps = String(btn.dataset.chain || \'\')\n            .split(\',\')\n            .map(function (s) { return s.trim(); })\n            .filter(Boolean);\n\n        if (!rawSteps.length) {\n            return;\n        }\n\n        var targetId = btn.dataset.target || \'\';\n        var target = targetId ? document.getElementById(targetId) : null;\n        var panel = target ? target.querySelector(\'.diagnostics-panel\') : null;\n\n        for (var i = 0; i < rawSteps.length; i++) {\n            if (FORBIDDEN_STEPS[rawSteps[i]] || !ALLOWED_STEPS[rawSteps[i]]) {\n                setPanel(target, panel, \'diagnostics-panel bad\', [\n                    \'Заблокирован недопустимый шаг цепочки: \' + rawSteps[i]\n                ]);\n                return;\n            }\n        }\n\n        var pauseSec = parseInt(btn.dataset.chainPause || \'0\', 10);\n        if (isNaN(pauseSec) || pauseSec < 0) {\n            pauseSec = 0;\n        }\n        if (pauseSec > 60) {\n            pauseSec = 60;\n        }\n\n        var startIndex = 0;\n        if (btn.dataset.resumeStep) {\n            var resumeIdx = rawSteps.indexOf(btn.dataset.resumeStep);\n            if (resumeIdx > 0) {\n                startIndex = resumeIdx;\n            }\n        }\n\n        var token = btn.dataset.token || \'\';\n        if (!token) {\n            setPanel(target, panel, \'diagnostics-panel bad\', [\n                \'Отсутствует токен действия. Выполните поиск повторно.\'\n            ]);\n            return;\n        }\n\n        var siblings = targetId\n            ? Array.prototype.filter.call(\n                document.querySelectorAll(\'.action-row\'),\n                function (b) { return b.dataset.target === targetId && !b.disabled; }\n            )\n            : [];\n        if (siblings.indexOf(btn) === -1) {\n            siblings.push(btn);\n        }\n\n        var phase1Unlocked = startIndex > 0;\n        var warnUnload = function (event) {\n            if (!phase1Unlocked) {\n                return;\n            }\n            event.preventDefault();\n            event.returnValue = \'\';\n        };\n\n        btn.dataset.chainRunning = \'1\';\n        siblings.forEach(function (b) { b.disabled = true; });\n        window.addEventListener(\'beforeunload\', warnUnload);\n\n        var log = [];\n        var hasWarning = false;\n        var currentStep = \'\';\n\n        if (startIndex > 0) {\n            log.push(\'[INFO] Повтор с шага \' + rawSteps[startIndex] + \' (PHASE 1 уже выполнен).\');\n        }\n\n        try {\n            for (var idx = startIndex; idx < rawSteps.length; idx++) {\n                var step = rawSteps[idx];\n                currentStep = step;\n                var stepNum = (idx + 1) + \'/\' + rawSteps.length;\n\n                setPanel(target, panel, \'diagnostics-panel loading\',\n                    log.concat([\'outlook end [\' + stepNum + \']: live-precheck \' + step + \'...\'])\n                );\n\n                var dryResp = await fetch(\'/api/port-action-dry-run\', {\n                    method: \'POST\',\n                    headers: { \'Content-Type\': \'application/json\' },\n                    body: JSON.stringify({\n                        action_id: step,\n                        token: token\n                    })\n                });\n                var precheck = await readJsonSafe(dryResp);\n                if (!dryResp.ok || !precheck.ok || !precheck.execution_token) {\n                    throw new Error(\n                        step + \' precheck: \'\n                        + formatErrorDetails(precheck, \'Повторная проверка не выполнена (HTTP \' + dryResp.status + \')\')\n                    );\n                }\n\n                var execNote = step === \'extreme_phase1\'\n                    ? \'unlock-learning (без save/рестарта)\'\n                    : \'lock-learning + save (без рестарта)\';\n                setPanel(target, panel, \'diagnostics-panel loading\',\n                    log.concat([\'outlook end [\' + stepNum + \']: выполняется \' + step + \' — \' + execNote + \'...\'])\n                );\n\n                var execResp = await fetch(\'/api/port-action-execute\', {\n                    method: \'POST\',\n                    headers: { \'Content-Type\': \'application/json\' },\n                    body: JSON.stringify({\n                        execution_token: precheck.execution_token\n                    })\n                });\n                var executed = await readJsonSafe(execResp);\n                if (!execResp.ok || !executed.ok) {\n                    throw new Error(\n                        step + \' execute: \'\n                        + formatErrorDetails(executed, \'Действие не завершено (HTTP \' + execResp.status + \')\')\n                    );\n                }\n\n                if (step === \'extreme_phase1\') {\n                    phase1Unlocked = true;\n                    btn.dataset.resumeStep = \'extreme_phase2\';\n                }\n\n                var vlansInfo = Array.isArray(executed.phase_vlans) && executed.phase_vlans.length\n                    ? \' (VLAN: \' + executed.phase_vlans.join(\', \') + \')\'\n                    : \'\';\n                log.push(\'[OK] \' + step + vlansInfo + (executed.status ? \' — \' + executed.status : \'\'));\n                formatStages(executed.stages).forEach(function (ln) { log.push(ln); });\n                if (executed.verify_warning) {\n                    hasWarning = true;\n                    log.push(\'  VERIFY WARNING: \' + executed.verify_warning);\n                }\n\n                if (idx < rawSteps.length - 1 && pauseSec > 0) {\n                    await sleepMs(pauseSec * 1000, function (secLeft) {\n                        if (secLeft > 0) {\n                            setPanel(target, panel, \'diagnostics-panel loading\',\n                                log.concat([\n                                    \'Пауза перед \' + rawSteps[idx + 1] + \': \' + secLeft\n                                    + \' сек... (не закрывайте страницу)\'\n                                ])\n                            );\n                        }\n                    });\n                }\n            }\n\n            phase1Unlocked = false;\n            delete btn.dataset.resumeStep;\n            setPanel(\n                target,\n                panel,\n                hasWarning ? \'diagnostics-panel warn\' : \'diagnostics-panel\',\n                [\'outlook end (EXTREME) — ВЫПОЛНЕНО (без отключения/рестарта порта):\'].concat(log)\n            );\n        } catch (err) {\n            var msg = err && err.message ? err.message : String(err);\n            if (currentStep === \'extreme_phase2\' && phase1Unlocked) {\n                if (isMissingPhase1StateError(msg)) {\n                    phase1Unlocked = false;\n                    delete btn.dataset.resumeStep;\n                } else {\n                    log.push(\n                        \'[ВНИМАНИЕ] PHASE 1 уже выполнен (unlock-learning активен, state сохранён). \'\n                        + \'Повторный клик «outlook end» сразу повторит PHASE 2 (lock-learning + save).\'\n                    );\n                }\n            }\n            setPanel(\n                target,\n                panel,\n                \'diagnostics-panel bad\',\n                log.concat([\'[ERR] \' + msg])\n            );\n        } finally {\n            phase1Unlocked = false;\n            window.removeEventListener(\'beforeunload\', warnUnload);\n            delete btn.dataset.chainRunning;\n            siblings.forEach(function (b) { b.disabled = false; });\n        }\n    }, true);\n}());\n</script>\n</body>\n</html>\n'



CORE_PAGE = '\n<!doctype html>\n<html lang="ru">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>CORE CONTROL</title>\n<style>\n:root{color-scheme:dark;--bg:#061320;--panel:#102437;--line:#35577c;--ink:#f0f6ff;--muted:#b9cada;--accent:#05cbe9;--error:#ffafaf}\n*{box-sizing:border-box}body{margin:0;background:linear-gradient(150deg,#071725,#05111c);color:var(--ink);font:16px/1.45 "Segoe UI",Arial,sans-serif;min-height:100vh}.card{max-width:1720px;margin:auto;padding:24px 30px}.heading{display:flex;align-items:center;justify-content:space-between;gap:14px;padding-bottom:18px;border-bottom:1px solid #1c354c}.heading h1{display:flex;align-items:center;gap:9px;font-size:clamp(22px,2.7vw,34px);margin:0;letter-spacing:.02em}.heading h1 span{color:var(--accent)}.core-logo{width:44px;height:44px;stroke:var(--accent);fill:none;stroke-width:3;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0}\n.search-form{display:grid;grid-template-columns:minmax(110px,.35fr) minmax(160px,1.4fr) minmax(95px,.35fr) minmax(108px,.38fr);gap:14px;margin:22px 0 20px}input,select,button,.link-button{font:inherit;color:var(--ink);border:1px solid var(--line);border-radius:10px;min-height:48px;padding:10px 15px;background:#102236;min-width:0}input,select{width:100%;font-size:19px}input::placeholder{color:#b0c1d3}button,.link-button{font-weight:700;cursor:pointer;text-align:center;white-space:nowrap;text-decoration:none;display:inline-flex;align-items:center;justify-content:center}button:hover,.link-button:hover{background:#1c3954}button:disabled{opacity:.45;cursor:not-allowed}#core-route-button{background:linear-gradient(135deg,#0086bd,#0076a0);border-color:#1de0fa;box-shadow:0 0 12px #00b7df22}#core-route-button:hover:enabled{background:#008db7}button:focus-visible,a:focus-visible,[role=button]:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid #29ddff;outline-offset:3px}\n.setup,.message,.summary,.ip89-v6-arp-status{padding:10px 14px;margin:12px 0;border-radius:8px;border:1px solid #24435b;color:var(--muted);overflow-wrap:anywhere}.setup code{color:var(--ink)}.message{color:var(--error);border-color:#965261;white-space:pre-wrap}.muted{color:var(--muted)}.ip89-v6-arp-status{color:#8ef0c8}\n.ip77-result{margin:22px 0 26px}.ip77-row{display:grid;grid-template-columns:minmax(0,1fr) 42px minmax(0,1.15fr) 42px minmax(0,1.55fr);align-items:center;min-width:0;margin:22px 0;position:relative}.ip89-left-stack,.ip77-endstack{display:grid;gap:18px;min-width:0}.ip77-meta,.ip77-endcard,.ip77-orb{border:2px solid var(--line);border-radius:15px;background:linear-gradient(145deg,#132c43,#0d1e30);padding:18px;min-width:0}.ip77-meta{min-height:110px;display:grid;align-content:center}.ip77-label,.ip77-hub-label,.ip77-endtitle{color:var(--muted);font-weight:700;font-size:16px;overflow-wrap:anywhere}.ip77-meta .ip77-label,.ip77-hub-label,.ip77-endtitle{border-left:4px solid var(--accent);padding-left:10px}.ip77-value{font-weight:700;overflow-wrap:anywhere}.ip77-meta .ip77-value{font-size:clamp(21px,2.4vw,34px);margin-top:8px}.ip89-downlink,.ip77-switch-icon,.ip77-endicon,.ip77-signal{display:none}.ip77-hub-wrap,.ip77-star{min-width:0;position:relative}.ip77-orb{min-height:180px;display:grid;align-items:center;border-color:#05d1ec;box-shadow:0 0 22px #00b9e62c,inset 0 0 14px #00b9e622}.ip77-hub-ip{font-size:clamp(22px,3.1vw,42px);font-weight:750;line-height:1.15;margin:18px 0 12px;overflow-wrap:anywhere}.ip89-switch-name{background:#14344c;border-radius:9px;padding:8px;font-weight:700;font-size:clamp(16px,1.8vw,26px);text-align:center;overflow-wrap:anywhere}.ip89-unresolved,.ip89-port-origin{color:#ffce87;font-size:13px;overflow-wrap:anywhere;margin-top:7px}\n.ip77-gap,.ip77-branches{align-self:center;height:2px;background:var(--accent);box-shadow:0 0 6px #10cfff88;position:relative}.ip77-gap::after,.ip77-branches::after{content:"";position:absolute;right:0;top:-3px;width:8px;height:8px;border-radius:50%;background:#76f4ff;box-shadow:0 0 6px #76f4ff}.ip77-endhead{display:flex;align-items:center;gap:9px;margin-bottom:8px}.ip77-endhead .ip77-label{padding-left:14px;color:var(--ink);font-size:22px;margin-top:5px}.ip77-vlans{display:flex;gap:7px;flex-wrap:wrap;margin-left:14px}.ip77-vlan{background:#142f48;border:1px solid #35577c;border-radius:6px;padding:4px 8px;color:var(--ink);font-weight:650}.ip77-client-grid{display:grid;gap:0}.ip77-client-cell{display:grid;grid-template-columns:minmax(0,.78fr) minmax(0,1.22fr);gap:9px;align-items:center;padding:7px 0;border-top:1px solid #29455e}.ip77-client-cell .ip77-label{font-size:15px;font-weight:500}.ip77-client-cell .ip77-value{font-size:clamp(14px,1.45vw,22px);min-width:0}.ip89-port-origin{grid-column:1/-1}.ip88-copy-switch-ip,.ip89-copy-value{cursor:pointer}.ip88-copied,.ip89-copied{color:#75f4be!important}.ip88-copy-switch-ip:hover,.ip89-copy-value:hover{color:#66e8ff}\ndetails{margin:12px 0;background:#102236;border:1px solid var(--line);border-radius:10px}summary{cursor:pointer;padding:14px;font-weight:650;color:var(--ink);overflow-wrap:anywhere}summary::marker{color:var(--accent)}.table-wrap{overflow:auto;padding:0 12px 12px}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #2b465e;overflow-wrap:anywhere}th{background:#10283c;color:var(--muted)}.bad{color:var(--error)}\n#core-route-dialog{border:1px solid #3a6686;border-radius:15px;background:#0c1e30;color:var(--ink);width:min(960px,calc(100% - 28px));max-height:90vh;padding:20px;box-shadow:0 18px 90px #0009}#core-route-dialog::backdrop{background:#020914bb}.route-header{display:flex;align-items:center;justify-content:space-between;gap:12px}.route-header h2{font-size:22px;margin:0}.route-header button{min-height:36px;padding:5px 12px}.route-state{margin:12px 0;color:#b9d9e8;font-weight:650;overflow-wrap:anywhere}.route-state[data-state=error]{color:#ffb0aa}.route-state[data-state=success]{color:#7ceac2}.route-chain{display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin:10px 0}.route-node{padding:6px 9px;border:1px solid #367395;border-radius:7px;background:#153148;font-size:13px;overflow-wrap:anywhere;max-width:100%}.route-log{max-height:52vh;overflow:auto;border:1px solid #2b465e;border-radius:8px}.route-log td{font-size:14px;vertical-align:top}.route-log td:first-child{width:20%}.route-log td:nth-child(2){width:23%}.route-foot{font-size:13px;color:var(--muted);margin:10px 0 0}\n@media(max-width:1020px){.card{padding:18px}.ip77-row{grid-template-columns:minmax(0,1fr);gap:14px}.ip77-gap,.ip77-branches{width:2px;height:16px;justify-self:center}.ip77-gap::after,.ip77-branches::after{top:auto;bottom:0;right:-3px}.ip77-meta,.ip77-orb{min-height:0}.ip89-left-stack{grid-template-columns:repeat(2,minmax(0,1fr))}.ip77-client-cell .ip77-value{font-size:19px}.ip77-hub-ip{font-size:30px}}@media(max-width:640px){.card{padding:12px}.heading h1{font-size:20px}.core-logo{width:30px;height:30px}.heading .link-button{font-size:13px;padding:8px;min-height:38px}.search-form{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}.search-form input,.search-form select{grid-column:1/-1}.ip89-left-stack{grid-template-columns:1fr}.ip77-meta,.ip77-endcard,.ip77-orb{padding:14px}.ip77-client-cell .ip77-value{font-size:16px}#core-route-dialog{padding:12px}.route-log td,.route-log th{font-size:12px;padding:6px}.route-header h2{font-size:19px}}\n@media(min-width:1021px){.ip89-left-stack,.ip77-endstack{position:relative}.ip89-left-stack::after,.ip77-endstack::before{content:"";position:absolute;top:25%;bottom:25%;width:2px;background:var(--accent);box-shadow:0 0 6px #10cfff88}.ip89-left-stack::after{right:-21px}.ip77-endstack::before{left:-21px}.ip77-meta,.ip77-endcard{position:relative}.ip77-meta::after,.ip77-endcard::before{content:"";position:absolute;top:50%;width:21px;height:2px;background:var(--accent);box-shadow:0 0 6px #10cfff88}.ip77-meta::after{right:-23px}.ip77-endcard::before{left:-23px}.ip77-gap{margin-left:21px}.ip77-branches{margin-right:21px}}\n.core-empty .ip77-orb{box-shadow:none;border-color:#35577c}.core-empty .ip77-value,.core-empty .ip77-hub-ip,.core-empty .ip89-switch-name{color:#a1b7c9}.core-empty .ip77-meta::after,.core-empty .ip77-endcard::before,.core-empty .ip89-left-stack::after,.core-empty .ip77-endstack::before,.core-empty .ip77-gap,.core-empty .ip77-branches{background:#35577c;box-shadow:none}.core-empty .ip77-gap::after,.core-empty .ip77-branches::after{display:none}.empty-note{color:var(--muted);padding:10px 14px;margin:0}.core-empty .ip77-meta{min-height:110px}\n\n/* ACTIONS-130: result cards and measured connectors only. */\n.search-form input,.search-form select{text-align:center;text-align-last:center}\n.card>.summary,.card>.message,.card>.ip89-v6-arp-status,.card>.setup{text-align:center}\n.ip77-row{isolation:isolate;--wire-color:#05cbe9}\n.core-empty .ip77-row{--wire-color:#35577c}\n.ip77-row .core-wires{position:absolute;inset:0;width:100%;height:100%;pointer-events:none;overflow:visible;z-index:0;color:var(--wire-color)}\n.core-wires path{fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;vector-effect:non-scaling-stroke}\n.core-wires circle{fill:currentColor;stroke:none}\n.ip77-row .ip89-left-stack,.ip77-row .ip77-endstack,.ip77-row .ip77-hub-wrap{position:relative;z-index:1}\n.ip77-row .ip77-meta,.ip77-row .ip77-endcard,.ip77-row .ip77-orb{text-align:center;display:grid;align-content:center;justify-items:stretch}\n.ip77-row .ip77-meta .ip77-label,.ip77-row .ip77-hub-label,.ip77-row .ip77-endtitle{border-left:0;padding-left:0;text-align:center}\n.ip77-row .ip77-endhead{justify-content:center;text-align:center}\n.ip77-row .ip77-endhead .ip77-label{padding-left:0}\n.ip77-row .ip77-vlans{justify-content:center;margin-left:0}\n.ip77-row .ip77-client-cell{grid-template-columns:repeat(2,minmax(0,1fr));text-align:center;justify-items:center}\n.ip77-row .ip77-client-cell>*{max-width:100%;overflow-wrap:anywhere}\n.ip77-row .ip77-meta::after,.ip77-row .ip77-endcard::before,.ip77-row .ip89-left-stack::after,.ip77-row .ip77-endstack::before,.ip77-row .ip77-gap::after,.ip77-row .ip77-branches::after{content:none!important;display:none!important}\n.ip77-row .ip77-gap,.ip77-row .ip77-branches{background:none!important;box-shadow:none!important;margin:0}\n@media(min-width:1021px){.ip77-row{grid-template-columns:minmax(0,1fr) 48px minmax(0,1.15fr) 48px minmax(0,1.55fr)}}\n@media(max-width:1020px){.ip77-row{gap:0}.ip77-row .ip89-left-stack{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.ip77-row .ip77-gap,.ip77-row .ip77-branches{height:34px}.ip77-row .ip77-endstack{grid-template-columns:minmax(0,1fr);padding-left:22px;gap:18px}.ip77-row .ip77-meta{min-height:96px}}\n@media(max-width:420px){.ip77-row .ip77-meta .ip77-value{font-size:18px}.ip77-row .ip77-meta{padding:10px}.ip77-row .ip77-client-cell{grid-template-columns:minmax(0,1fr)}.ip77-row .ip77-endcard{padding:12px}}\n\n/* ACTIONS-131: independent route input, terminal and adaptive device cards. */\n.search-form{grid-template-columns:minmax(110px,.35fr) minmax(0,1.5fr) minmax(95px,.38fr);margin-bottom:14px}\n.route-form{display:grid;grid-template-columns:minmax(110px,.35fr) minmax(0,1.5fr) minmax(95px,.38fr);align-items:center;gap:14px;margin:0 0 20px;padding:12px;border:1px solid #05cbe9;border-radius:12px;box-shadow:0 0 14px #00c2e51f;min-width:0}\n.route-form-label{text-align:center;font-size:20px;font-weight:700;color:#e7faff}.route-form input{text-align:center;min-width:0}\n.ip77-result:not(.core-empty) .ip89-switch-name:not([data-copy-value=""]):not([data-copy-value="—"]):not([data-copy-value="-"]){color:#ffeb78;background:#292718;border:1px solid #f4d53d;box-shadow:0 0 9px #ffdb4166,inset 0 0 9px #ffe94c18;text-shadow:0 0 5px #ffd74d66}\n.ip77-result:not(.core-empty) .ip89-copy-client-ip:not([data-copy-value=""]):not([data-copy-value="—"]):not([data-copy-value="-"]){color:#63d6ff;background:#092c43;border:1px solid #24baff;box-shadow:0 0 9px #159cff55}\n.ip77-result:not(.core-empty) .ip89-copy-client-mac:not([data-copy-value=""]):not([data-copy-value="—"]):not([data-copy-value="-"]){color:#9dff99;background:#102e24;border:1px solid #48e875;box-shadow:0 0 9px #2bff7350}\n.ip89-copy-client-ip,.ip89-copy-client-mac{padding:3px 7px;border-radius:6px;width:100%;text-align:center}\n.route-results{padding:16px;margin:24px 0 12px;border:1px solid #05cbe9;border-radius:14px;background:#091b2a;box-shadow:0 0 16px #00b7df20;min-width:0}.route-results[hidden]{display:none}\n.route-context{font-size:14px;color:var(--muted);overflow-wrap:anywhere;margin-top:8px}.route-state{margin:8px 0 14px}.route-state[data-state=running]{color:#6ce6ff}\n.route-terminal,.route-topology{border:1px solid #35577c;border-radius:9px;overflow:hidden;min-width:0;background:#06111c}.route-topology{margin-top:14px;background:#0b2031}\n.route-panel-title{padding:8px 12px;background:#102b40;border-bottom:1px solid #35577c;font-weight:650;display:flex;flex-wrap:wrap;justify-content:space-between;gap:6px;text-align:left}.route-panel-title span+span{font-size:13px;color:var(--muted);font-weight:500}\n#core-route-events{margin:0;padding:12px;min-height:104px;max-height:290px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font:14px/1.55 Consolas,"Liberation Mono",monospace;color:#d7e5f2;tab-size:4}.route-line{display:block;min-width:0}.route-tag{color:#82f0a5}.route-line[data-level=command] .route-tag{color:#6dd8ff}.route-line[data-level=warning] .route-tag{color:#ffcf78}.route-line[data-level=error] .route-tag{color:#ff9999}\n.route-chain{display:flex;flex-wrap:nowrap;align-items:stretch;gap:0;padding:16px 12px;margin:0;overflow-x:auto;min-width:0}.route-node{display:flex;flex:1 0 136px;max-width:none;min-width:0;flex-direction:column;justify-content:center;align-items:center;gap:5px;padding:10px 8px;min-height:94px;text-align:center;border:1px solid #05cbe9;background:#0b293d;box-shadow:0 0 8px #00d5ef22}.route-node strong,.route-node span{display:block;max-width:100%;overflow-wrap:anywhere}.route-node strong{font-size:15px;color:#ffe66d}.route-node .route-node-ip{font:13px Consolas,"Liberation Mono",monospace;color:#e3f6ff}.route-node small{font-size:11px;color:#b7c8d5;overflow-wrap:anywhere}.route-node[data-state=attempt]{border-color:#aa8947;box-shadow:none;background:#26251d}.route-node[data-state=target]{border-color:#48e875;box-shadow:0 0 9px #2bff7350;background:#113127}.route-link{display:flex;flex:0 0 34px;align-items:center;justify-content:center;font-size:24px;color:#05cbe9}.route-link[data-state=attempt]{color:#ac914e}\n@media(max-width:640px){.search-form{grid-template-columns:1fr 1fr;gap:9px}.search-form button{grid-column:1/-1}.route-form{grid-template-columns:minmax(0,1fr);gap:8px;padding:10px}.route-form-label{font-size:17px}.route-form input,.route-form button{width:100%;font-size:16px}.route-results{padding:10px}.route-header button{font-size:12px}.route-chain{flex-direction:column;overflow-x:hidden;padding:10px;align-items:stretch}.route-node{flex:0 0 auto;min-height:72px}.route-link{flex:0 0 28px;transform:rotate(90deg)}#core-route-events{font-size:12px}.route-panel-title{font-size:13px}}\n\n</style>\n</head>\n<body>\n<!-- ACTIONS-129-CORE-CONTROL -->\n<!-- ACTIONS-130-CORE-ALIGNMENT -->\n<!-- ACTIONS-131-CORE-ROUTE -->\n<!-- ACTIONS-89-V3-RUNTIME: stacked-left-enlarged-orb -->\n<div class="card">\n    <div class="heading">\n        <h1><svg class="core-logo" viewBox="0 0 48 48" aria-hidden="true"><path d="M24 4 44 15 24 26 4 15 24 4 M4 24l20 11 20-11 M4 33l20 11 20-11"/></svg> CORE <span>CONTROL</span></h1>\n        <a class="link-button secondary" href="/">← Назад</a>\n    </div>\n\n    {% if configured == 0 %}\n    <div class="setup">\n        Ядра пока не добавлены. Для добавления первого ядра запусти на Astra:\n        <br><code>sudo /opt/portsec/bin/portsec-core-add</code>\n        <div class="muted">Скрипт сам спросит площадку, имя и IP. Дмитровка/Житная: Nexus NX-OS; Нарвская: Catalyst 4507 IOS.</div>\n    </div>\n    {% endif %}\n\n    <form id="core-control-form" class="search-form" method="post">\n        <select name="site" aria-label="Площадка" required>\n            {% for item in site_options %}\n            <option value="{{ item.site }}" {% if item.site == selected_site %}selected{% endif %}>{{ item.site_label }}</option>\n            {% endfor %}\n        </select>\n        <input\n            name="mac"\n            value="{{ mac }}"\n            placeholder="IP или MAC" aria-label="IP или MAC"\n            autocomplete="off"\n            required\n        >\n        <button type="submit" class="find-button" {% if configured == 0 %}disabled{% endif %}>Найти</button>\n    </form>\n    <form id="core-route-form" class="route-form" aria-label="Поиск маршрута">\n        <label for="core-route-target" class="route-form-label">Маршрут</label>\n        <input id="core-route-target" name="target" placeholder="IP конечного коммутатора" aria-label="IP конечного коммутатора" autocomplete="off" required>\n        <button type="submit" id="core-route-button" {% if configured == 0 %}disabled{% endif %}>Построить</button>\n    </form>\n    <!-- ACTIONS-89 v6: IP-to-MAC diagnostic status; no speculative endpoint data. -->\n    {% if requested_client_ip and resolved_ip_mac %}\n    <div class="ip89-v6-arp-status">ARP: {{ requested_client_ip }} → {{ resolved_ip_mac }} · поиск коммутатора по MAC</div>\n    {% endif %}\n\n    {% if error %}<div class="message">{{ error }}</div>{% endif %}\n\n    {% if searched and not error %}\n{% if rows %}\n    \n<div class="ip77-result">\n  {% for row in rows %}\n  <div class="ip77-row">\n    <svg class="core-wires" aria-hidden="true" focusable="false"></svg>\n    <div class="ip89-left-stack">\n      <div class="ip77-meta"><div class="ip77-label">Площадка</div><div class="ip77-value">{{ row.site_label }}</div></div>\n      <div class="ip89-downlink" aria-hidden="true"><span></span></div>\n      <div class="ip77-meta"><div class="ip77-label">IP ядра</div><div class="ip77-value">{{ row.host }}</div></div>\n    </div>\n    <div class="ip77-gap ip89-left-connector" aria-hidden="true"></div>\n    <div class="ip77-hub-wrap">\n      <div class="ip77-star">\n        <div class="ip77-orb">\n          <div class="ip77-orb-inner">\n            <div class="ip77-switch-icon"></div>\n            <div class="ip77-hub-label">IP коммутатора</div>\n            <div class="ip77-hub-ip ip88-copy-switch-ip"\n                 role="button"\n                 tabindex="0"\n                 data-switch-ip="{{ row.switch_ip|default("—") }}"\n                 title="Нажмите, чтобы скопировать IP коммутатора">{{ row.switch_ip|default("—") }}</div>\n            <div class="ip89-switch-name ip89-copy-value" role="button" tabindex="0" data-copy-value="{{ row.switch_name|default("—") }}" data-copy-label="Имя коммутатора" title="Нажмите, чтобы скопировать имя коммутатора">{{ row.switch_name|default("—") }}</div>\n          </div>\n          {% if not row.get("switch_ip") or row.get("switch_ip") in ["—", "-"] %}<div class="ip89-unresolved">Конечный коммутатор не определён</div>{% endif %}\n        </div>\n      </div>\n    </div>\n    <div class="ip77-branches" aria-hidden="true">\n      <div class="ip77-branch top"><span class="ip77-signal"></span></div>\n      <div class="ip77-branch bottom"><span class="ip77-signal" style="animation-delay:.7s"></span></div>\n    </div>\n\n    <div class="ip77-endstack">\n      <div class="ip77-endcard">\n        <div class="ip77-endhead">\n          <div class="ip77-endicon">◇</div>\n          <div><div class="ip77-endtitle">L3 интерфейс</div>{% set l3_value = row.get("l3_interface") %}{% if l3_value and l3_value not in ["—", "-"] %}<div class="ip77-label">{{ l3_value }}</div>{% endif %}</div>\n        </div>\n        <div class="ip77-vlans">\n          {% for vlan_row in rows %}\n            {% if vlan_row.mac == row.mac and vlan_row.vlan %}\n            <span class="ip77-vlan">VLAN {{ vlan_row.vlan }}</span>\n            {% endif %}\n          {% endfor %}\n        </div>\n      </div>\n      <div class="ip77-endcard">\n        <div class="ip77-endhead">\n          <div class="ip77-endicon">▣</div>\n          <div class="ip77-endtitle">L2 порт</div>\n        </div>\n        <div class="ip77-client-grid">\n          <div class="ip77-client-cell">{% set display_port = row.get("l2_port") %}{% if not display_port or display_port in ["—", "-"] %}{% set display_port = row.get("port") or row.get("endpoint_port") or "—" %}{% endif %}<div class="ip77-label">Порт</div><div class="ip77-value">{{ display_port }}</div>{% if (not row.get("switch_ip") or row.get("switch_ip") in ["—", "-"]) and display_port not in ["—", "-"] %}<div class="ip89-port-origin" title="Это порт, обнаруженный ядром; конечный access-порт не подтверждён">порт ядра (access не подтверждён)</div>{% endif %}</div>\n          <div class="ip77-client-cell"><div class="ip77-label">IP клиента</div><div class="ip77-value ip77-client-ip ip89-copy-value ip89-copy-client-ip"\n               role="button"\n               tabindex="0"\n               data-copy-value="{{ row.ip|default("—") }}"\n               data-copy-label="IP клиента"\n               title="Нажмите, чтобы скопировать IP клиента">{{ row.ip|default("—") }}</div></div>\n          <div class="ip77-client-cell"><div class="ip77-label">MAC клиента</div><div class="ip77-value ip89-copy-value ip89-copy-client-mac"\n               role="button"\n               tabindex="0"\n               data-copy-value="{{ row.mac }}"\n               data-copy-label="MAC клиента"\n               title="Нажмите, чтобы скопировать MAC клиента">{{ row.mac }}</div></div>\n        </div>\n      </div>\n    </div>\n  </div>\n  {% endfor %}\n</div>\n\n    {% else %}\n    <div class="summary">IP по этому MAC на настроенных ядрах не найден.</div>\n    {% endif %}\n\n{% endif %}\n{% if not rows or error or not searched %}\n<div class="ip77-result core-empty" aria-label="Информация о сети">\n  <div class="ip77-row">\n    <svg class="core-wires" aria-hidden="true" focusable="false"></svg>\n    <div class="ip89-left-stack"><div class="ip77-meta"><div class="ip77-label">Площадка</div><div class="ip77-value" id="core-empty-site">{% for item in site_options %}{% if item.site == selected_site %}{{ item.site_label }}{% endif %}{% else %}—{% endfor %}</div></div><div class="ip77-meta"><div class="ip77-label">IP ядра</div><div class="ip77-value">—</div></div></div>\n    <div class="ip77-gap" aria-hidden="true"></div>\n    <div class="ip77-hub-wrap"><div class="ip77-orb"><div><div class="ip77-hub-label">IP коммутатора</div><div class="ip77-hub-ip">—</div><div class="ip89-switch-name">—</div></div></div></div>\n    <div class="ip77-branches" aria-hidden="true"></div>\n    <div class="ip77-endstack"><div class="ip77-endcard"><div class="ip77-endhead"><div><div class="ip77-endtitle">L3 интерфейс</div><div class="ip77-label">—</div></div></div></div><div class="ip77-endcard"><div class="ip77-endhead"><div class="ip77-endtitle">L2 порт</div></div><div class="ip77-client-grid">{% for label in [\'Порт\',\'IP клиента\',\'MAC клиента\'] %}<div class="ip77-client-cell"><div class="ip77-label">{{ label }}</div><div class="ip77-value">—</div></div>{% endfor %}</div></div></div>\n  </div>\n</div>\n{% endif %}\n<section id="core-route-results" class="route-results" aria-labelledby="core-route-title" hidden>\n  <div class="route-header"><h2 id="core-route-title">Результат маршрута</h2><button type="button" id="core-route-close" aria-label="Свернуть результат">Свернуть</button></div>\n  <div id="core-route-context" class="route-context"></div>\n  <div id="core-route-state" class="route-state" role="status" aria-live="polite"></div>\n  <div class="route-terminal"><div class="route-panel-title">›_ Журнал построения маршрута</div><pre id="core-route-events" tabindex="0" aria-label="Журнал выполнения команд"></pre></div>\n  <div class="route-topology"><div class="route-panel-title"><span id="core-route-chain-title">Ход поиска</span><span id="core-route-count"></span></div><div id="core-route-chain" class="route-chain" aria-label="Устройства маршрута"></div></div>\n</section>\n<noscript><p class="message">Для поиска маршрута требуется JavaScript. Обычный поиск доступен.</p></noscript>\n</div>\n<!-- ACTIONS-88-RUNTIME: copy-switch-ip -->\n\n<script>\n(function(){\n    "use strict";\n\n    function fallbackCopy(value){\n        var area = document.createElement("textarea");\n        area.value = value;\n        area.setAttribute("readonly", "readonly");\n        area.style.position = "fixed";\n        area.style.left = "-9999px";\n        document.body.appendChild(area);\n        area.select();\n        var ok = false;\n        try {\n            ok = document.execCommand("copy");\n        } catch (error) {\n            ok = false;\n        }\n        area.remove();\n        return ok ? Promise.resolve() : Promise.reject(new Error("copy failed"));\n    }\n\n    function copyValue(value){\n        if (navigator.clipboard && window.isSecureContext) {\n            return navigator.clipboard.writeText(value);\n        }\n        return fallbackCopy(value);\n    }\n\n    function activate(element){\n        var value = (element.getAttribute("data-switch-ip") || "").trim();\n        if (!value || value === "—" || value === "-") {\n            return;\n        }\n\n        copyValue(value).then(function(){\n            element.classList.add("ip88-copied");\n            element.title = "Скопировано: " + value;\n            window.setTimeout(function(){\n                element.classList.remove("ip88-copied");\n                element.title = "Нажмите, чтобы скопировать IP коммутатора";\n            }, 900);\n        }).catch(function(){\n            element.title = "Не удалось скопировать";\n        });\n    }\n\n    document.querySelectorAll(".ip88-copy-switch-ip").forEach(function(element){\n        element.addEventListener("click", function(){\n            activate(element);\n        });\n        element.addEventListener("keydown", function(event){\n            if (event.key === "Enter" || event.key === " ") {\n                event.preventDefault();\n                activate(element);\n            }\n        });\n    });\n}());\n</script>\n\n<!-- ACTIONS-89-RUNTIME: copy-client-ip-mac -->\n\n<script>\n(function(){\n    "use strict";\n\n    function fallbackCopy(value){\n        var area = document.createElement("textarea");\n        area.value = value;\n        area.setAttribute("readonly", "readonly");\n        area.style.position = "fixed";\n        area.style.left = "-9999px";\n        document.body.appendChild(area);\n        area.select();\n        var ok = false;\n        try {\n            ok = document.execCommand("copy");\n        } catch (error) {\n            ok = false;\n        }\n        area.remove();\n        return ok ? Promise.resolve() : Promise.reject(new Error("copy failed"));\n    }\n\n    function copyValue(value){\n        if (navigator.clipboard && window.isSecureContext) {\n            return navigator.clipboard.writeText(value);\n        }\n        return fallbackCopy(value);\n    }\n\n    function activate(element){\n        var value = (element.getAttribute("data-copy-value") || "").trim();\n        var label = (element.getAttribute("data-copy-label") || "Значение").trim();\n        if (!value || value === "—" || value === "-") {\n            return;\n        }\n\n        copyValue(value).then(function(){\n            element.classList.add("ip89-copied");\n            element.title = "Скопировано: " + value;\n            window.setTimeout(function(){\n                element.classList.remove("ip89-copied");\n                element.title = "Нажмите, чтобы скопировать " + label;\n            }, 900);\n        }).catch(function(){\n            element.title = "Не удалось скопировать";\n        });\n    }\n\n    document.querySelectorAll(".ip89-copy-value").forEach(function(element){\n        element.addEventListener("click", function(){\n            activate(element);\n        });\n        element.addEventListener("keydown", function(event){\n            if (event.key === "Enter" || event.key === " ") {\n                event.preventDefault();\n                activate(element);\n            }\n        });\n    });\n}());\n</script>\n\n<!-- ACTIONS-89-V5-RUNTIME: switch-names-from-inventory -->\n<!-- ACTIONS-89-V6-RUNTIME: client-ip-to-mac-arp -->\n<script>\n(function(){\n\'use strict\';\nconst form=document.getElementById(\'core-control-form\'),routeForm=document.getElementById(\'core-route-form\'),button=document.getElementById(\'core-route-button\'),panel=document.getElementById(\'core-route-results\');\nconst context=document.getElementById(\'core-route-context\'),state=document.getElementById(\'core-route-state\'),events=document.getElementById(\'core-route-events\'),chain=document.getElementById(\'core-route-chain\'),count=document.getElementById(\'core-route-count\'),title=document.getElementById(\'core-route-chain-title\'),targetField=document.getElementById(\'core-route-target\');\nlet active=false,token=\'\',generation=0,failures=0;\nconst emptySite=document.getElementById(\'core-empty-site\');\nif(emptySite)form.elements.site.addEventListener(\'change\',()=>{emptySite.textContent=form.elements.site.selectedOptions[0]?.textContent||\'—\';});\nfunction status(text,kind){state.textContent=text;state.dataset.state=kind||\'\';}\nfunction open(){panel.hidden=false;}\nfunction busy(value){active=value;button.textContent=value?\'Показать поиск\':\'Построить\';targetField.readOnly=value;}\nfunction log(stage,host,detail){\n const row=document.createElement(\'span\'),tag=document.createElement(\'span\');row.className=\'route-line\';tag.className=\'route-tag\';\n const kind=stage===\'Команда\'?\'command\':stage===\'CLI\'?\'warning\':stage===\'Ошибка\'?\'error\':\'event\';row.dataset.level=kind;\n tag.textContent=\'[\'+stage+\'] \';row.append(tag,document.createTextNode((host?host+\'  \':\'\')+detail));events.append(row);\n}\nfunction show(data){\n context.textContent=(data.site||\'\')+\' / \'+(data.target||\'\');\n status(data.status||\'Нет ответа\',data.running?\'running\':data.success?\'success\':\'error\');\n const bottom=events.scrollHeight-events.scrollTop-events.clientHeight<40, oldTop=events.scrollTop,oldLeft=chain.scrollLeft;\n events.replaceChildren();chain.replaceChildren();\n const nodes=new Map();\n for(const item of (Array.isArray(data.events)?data.events:[])){\n  if(!Array.isArray(item)||item.length<3)continue;\n  const [stage,host,detail]=item.map(String);log(stage,host,detail);\n  if(stage===\'Узел\'&&!nodes.has(host))nodes.set(host,{name:detail,host,ssh:false,evidence:false,port:\'\',target:false});\n  const node=nodes.get(host);if(!node)continue;\n  if(stage===\'SSH\')node.ssh=true;\n  if(stage===\'FDB\'){node.evidence=true;node.port=detail.replace(/^Выходной порт\\s*/,\'\');}\n  if(stage===\'Цель\'&&host===data.target){node.target=true;node.evidence=true;}\n }\n if(!data.running&&!data.success)log(\'Ошибка\',\'\',data.status||\'Путь не определён\');\n const list=Array.from(nodes.values()),complete=Boolean(data.success&&list.length&&list[list.length-1].target&&list.every(n=>n.ssh&&n.evidence));\n title.textContent=complete?\'Подтверждённый маршрут\':\'Ход поиска\';\n count.textContent=complete?\'Переходов: \'+(list.length-1)+\' · Промежуточных: \'+Math.max(0,list.length-2):\'Устройств в ходе поиска: \'+list.length;\n for(const [i,n] of list.entries()){\n  if(i){const arrow=document.createElement(\'span\');arrow.className=\'route-link\';arrow.dataset.state=n.evidence&&n.ssh?\'connected\':\'attempt\';arrow.textContent=\'→\';arrow.setAttribute(\'aria-hidden\',\'true\');chain.append(arrow);}\n  const card=document.createElement(\'div\'),name=document.createElement(\'strong\'),address=document.createElement(\'span\'),note=document.createElement(\'small\');\n  card.className=\'route-node\';card.dataset.state=n.target&&n.ssh?\'target\':n.evidence&&n.ssh?\'connected\':\'attempt\';\n  name.textContent=n.name||n.host;address.className=\'route-node-ip\';address.textContent=n.host;\n  note.textContent=n.target&&n.ssh?\'Цель подтверждена\':(i===0?\'Ядро · \':\'\')+(n.port?\'Порт \'+n.port:n.ssh?\'SSH подключён, проверка\':\'Подключение не подтверждено\');\n  card.append(name,address,note);chain.append(card);\n }\n events.scrollTop=bottom?events.scrollHeight:oldTop;chain.scrollLeft=oldLeft;\n}\nasync function requestRoute(fields){\n const ctrl=new AbortController(),timer=setTimeout(()=>ctrl.abort(),12000);\n try{\n  const url=new URL(window.location.href);url.hash=\'\';url.searchParams.delete(\'trace_job\');\n  const response=await fetch(url.href,{method:\'POST\',credentials:\'same-origin\',redirect:\'error\',cache:\'no-store\',headers:{\'Content-Type\':\'application/x-www-form-urlencoded\',\'Accept\':\'application/json\'},body:new URLSearchParams(fields),signal:ctrl.signal});\n  if(!(response.headers.get(\'Content-Type\')||\'\').includes(\'application/json\'))throw new Error(\'HTTP \'+response.status+\' — сервер не вернул ответ CORE CONTROL\');\n  const data=await response.json();if(!response.ok)throw new Error(data.status||\'HTTP \'+response.status);return data;\n }finally{clearTimeout(timer);}\n}\nasync function poll(id){\n if(id!==generation||!active)return;\n try{const data=await requestRoute({trace_path:\'status\',trace_job:token});if(id!==generation)return;failures=0;show(data);busy(Boolean(data.running));}\n catch(e){if(id!==generation)return;failures++;status(\'Не удалось получить статус: \'+e.message+(failures<3?\' — повтор запроса.\':\' — опрос на сервере мог продолжиться.\'),\'error\');if(failures>=3)busy(false);}\n if(active)setTimeout(()=>poll(id),1800);\n}\nrouteForm.addEventListener(\'submit\',async function(e){\n e.preventDefault();open();if(active){panel.scrollIntoView({block:\'nearest\'});return;}\n const input=targetField.value.trim(),site=form.elements.site.value;\n events.replaceChildren();chain.replaceChildren();count.textContent=\'\';title.textContent=\'Ход поиска\';context.textContent=site+\' / \'+input;\n if(!/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(input)||input.split(\'.\').some(x=>Number(x)>255)){status(\'Для маршрута введи IPv4 конечного коммутатора.\',\'error\');return;}\n if(!site){status(\'Выбери площадку в верхней строке.\',\'error\');return;}\n busy(true);token=\'\';failures=0;const id=++generation;status(\'Запускаем поиск…\',\'running\');\n panel.scrollIntoView({block:\'nearest\'});\n try{const data=await requestRoute({trace_path:\'1\',site:site,mac:input});if(id!==generation)return;token=data.token;show(data);busy(Boolean(data.running));if(active&&token)setTimeout(()=>poll(id),300);else if(active){busy(false);status(\'Сервер не вернул идентификатор поиска.\',\'error\');}}\n catch(e){if(id!==generation)return;busy(false);status(\'Не удалось запустить поиск: \'+e.message,\'error\');log(\'Ошибка\',\'\',e.message);}\n});\ndocument.getElementById(\'core-route-close\').addEventListener(\'click\',()=>{panel.hidden=true;});\n})();\n</script>\n<script>\n// ACTIONS-130: measure real card edges; no fixed vertical percentages.\n(function(){\n \'use strict\';\n const NS=\'http://www.w3.org/2000/svg\';\n const rows=Array.from(document.querySelectorAll(\'.ip77-row\'));\n if(!rows.length)return;\n function draw(row){\n  const svg=row.querySelector(\'.core-wires\'), hub=row.querySelector(\'.ip77-orb\');\n  const left=Array.from(row.querySelectorAll(\'.ip89-left-stack > .ip77-meta\'));\n  const right=Array.from(row.querySelectorAll(\'.ip77-endstack > .ip77-endcard\'));\n  const origin=row.getBoundingClientRect();\n  if(!svg||!hub||!origin.width||!origin.height)return;\n  svg.setAttribute(\'viewBox\',`0 0 ${origin.width} ${origin.height}`);svg.replaceChildren();\n  function bounds(el){const b=el.getBoundingClientRect();return {l:b.left-origin.left,r:b.right-origin.left,t:b.top-origin.top,b:b.bottom-origin.top,x:(b.left+b.right)/2-origin.left,y:(b.top+b.bottom)/2-origin.top};}\n  function path(points){const e=document.createElementNS(NS,\'path\');e.setAttribute(\'d\',points.map((p,i)=>(i?\'L\':\'M\')+p[0]+\' \'+p[1]).join(\' \'));svg.appendChild(e);}\n  function dot(x,y){const e=document.createElementNS(NS,\'circle\');e.setAttribute(\'cx\',x);e.setAttribute(\'cy\',y);e.setAttribute(\'r\',3);svg.appendChild(e);}\n  const h=bounds(hub), l=left.map(bounds), r=right.map(bounds);\n  if(!l.length||!r.length)return;\n  if(window.matchMedia(\'(min-width:1021px)\').matches){\n   const lx=(Math.max(...l.map(a=>a.r))+h.l)/2,rx=(h.r+Math.min(...r.map(a=>a.l)))/2;\n   for(const a of l){path([[a.r,a.y],[lx,a.y],[lx,h.y],[h.l,h.y]]);dot(a.r,a.y);}\n   for(const a of r){path([[h.r,h.y],[rx,h.y],[rx,a.y],[a.l,a.y]]);dot(a.l,a.y);}\n   dot(h.l,h.y);dot(h.r,h.y);\n  }else{\n   const ly=(Math.max(...l.map(a=>a.b))+h.t)/2;\n   for(const a of l){path([[a.x,a.b],[a.x,ly],[h.x,ly],[h.x,h.t]]);dot(a.x,a.b);}\n   dot(h.x,h.t);\n   // Right stack has its own clear left gutter; route around the cards, not through them.\n   const ry=(h.b+Math.min(...r.map(a=>a.t)))/2,rx=Math.min(...r.map(a=>a.l))-11;\n   for(const a of r){path([[h.x,h.b],[h.x,ry],[rx,ry],[rx,a.y],[a.l,a.y]]);dot(a.l,a.y);}\n   dot(h.x,h.b);\n  }\n }\n let pending=false;function refresh(){if(pending)return;pending=true;requestAnimationFrame(()=>{pending=false;rows.forEach(draw);});}\n if(\'ResizeObserver\' in window){const ro=new ResizeObserver(refresh);for(const row of rows){ro.observe(row);row.querySelectorAll(\'.ip77-meta,.ip77-orb,.ip77-endcard\').forEach(el=>ro.observe(el));}}\n window.addEventListener(\'resize\',refresh,{passive:true});window.addEventListener(\'load\',refresh);if(document.fonts)document.fonts.ready.then(refresh);refresh();\n})();\n\n</script>\n\n<!-- TRACE_SOLAR_R10 -->\n<style>\n#ts-r10{padding:1.5vh 2.4vw 5vh;min-height:100vh;--fire:#ff9f3b;--edge:#bf603b;--light:#ffe3ad;--cut:polygon(0 10px,10px 0,calc(100% - 10px) 0,100% 10px,100% calc(100% - 10px),calc(100% - 10px) 100%,10px 100%,0 calc(100% - 10px))}\n#ts-r10 .trace-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 1.4vw 2vh}\n#ts-r10 .trace-brand{display:flex;align-items:center;gap:1.2vw;font-size:clamp(23px,3vw,54px);font-weight:750;letter-spacing:.025em;white-space:nowrap;line-height:1}\n#ts-r10 .trace-brand svg{width:clamp(35px,4.5vw,75px);height:clamp(35px,4.5vw,75px);color:#ffca66;filter:drop-shadow(0 0 8px #ff7b12)}\n#ts-r10 .trace-brand b{color:#ffce85;text-shadow:0 0 17px #ff6a20}\n#ts-r10 .trace-brand:focus-visible{outline-offset:3px}\n#ts-r10 .solar-frame{position:relative;isolation:isolate;border:1px solid #ed9458;clip-path:var(--cut);background:linear-gradient(125deg,#2c170a55,#30130c44 50%,#110b0a55);box-shadow:inset 0 0 12px #f98a2c28}\n#ts-r10 .solar-frame:before{content:"";position:absolute;inset:0;pointer-events:none;background:linear-gradient(95deg,transparent 4%,#ffb35a45 45%,#fff0c6a0 50%,transparent 58%) top/100% 1px no-repeat,linear-gradient(95deg,transparent 15%,#f57a28a0 45%,#fff1c8 50%,transparent 65%) bottom/100% 2px no-repeat;z-index:2}\n#ts-r10 .solar-clock{display:flex;align-items:center;gap:14px;padding:8px 18px;font-size:clamp(11px,1vw,18px);white-space:nowrap}\n#ts-r10 .solar-clock svg{width:clamp(30px,3.8vw,63px);height:auto;color:#ffb12e;filter:drop-shadow(0 0 6px #fc7c06)}\n#ts-r10 .solar-clock strong{display:block;font-size:clamp(17px,1.3vw,25px)}\n#ts-r10 .solar-clock time{font-weight:750;font-size:clamp(19px,2.1vw,39px);display:block;text-align:right;font-variant-numeric:tabular-nums}\n#ts-r10 .solar-clock small{display:block;text-align:right;color:#e8cbb2;margin-top:3px}\n#ts-r10 .solar-clock .clock-values{border-left:1px solid #c57448;padding-left:14px}\n#ts-r10 .trace-form{display:grid;grid-template-columns:minmax(0,1fr) clamp(100px,14vw,255px);gap:1.3vw;margin:0 1.3vw 2vh}\n#ts-r10 .trace-form label{display:flex;align-items:center;gap:15px;padding:0 1.3vw;height:clamp(48px,6.6vh,78px);background:#130c09a8}\n#ts-r10 .trace-form svg{width:28px;height:28px;color:#ffd165;flex:none}\n#ts-r10 .trace-form input{border:0;outline:0;background:transparent;color:#fff4e8;font:inherit;font-size:clamp(15px,1.5vw,27px);min-width:0;width:100%;height:100%}\n#ts-r10 .trace-form input::placeholder{color:#d8bdb0}\n#ts-r10 .trace-form label:focus-within{box-shadow:inset 0 0 0 2px #ffd27b}\n#ts-r10 .trace-form button{cursor:pointer;color:#fff0d4;font-weight:700;font-size:clamp(16px,1.6vw,29px);background:linear-gradient(120deg,#5c260fbb,#20110cdd,#7c290fa0)}\n#ts-r10 .trace-form button:hover{background:#713216}\n#ts-r10 .trace-panel{padding:1.8vh 2.2vw 3.2vh;min-height:65vh;clip-path:polygon(0 22px,22px 0,calc(100% - 22px) 0,100% 22px,100% calc(100% - 22px),calc(100% - 22px) 100%,22px 100%,0 calc(100% - 22px));background:linear-gradient(130deg,#28150e55,#0c080744,#2d170b66)}\n#ts-r10 .trace-panel-head{display:flex;align-items:center;gap:13px;margin:0 0 2.2vh;justify-content:space-between;flex-wrap:wrap}\n#ts-r10 .trace-panel h1{font-size:clamp(21px,2.3vw,42px);margin:0;display:flex;align-items:center;gap:14px}\n#ts-r10 .trace-panel h1 svg{width:clamp(27px,3vw,52px);height:clamp(27px,3vw,52px);color:#ffca63}\n#ts-r10 .trace-feedback{font-size:clamp(12px,.95vw,18px);color:#ffcf99;max-width:60%;text-align:right}\n#ts-r10 .trace-feedback[data-tone=error]{color:#ffb6a1}\n#ts-r10 .trace-feedback[data-tone=ok]{color:#ffd697}\n#ts-r10 .trace-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:1.2vh 1vw}\n#ts-r10 .trace-tile{min-width:0;min-height:0;height:clamp(205px,27.7vh,400px);display:flex;flex-direction:column;align-items:center;justify-content:space-between;padding:1vh .65vw 1.1vh;clip-path:polygon(0 17px,17px 0,calc(100% - 17px) 0,100% 17px,100% calc(100% - 17px),calc(100% - 17px) 100%,17px 100%,0 calc(100% - 17px));background:linear-gradient(150deg,#54271544,#1a0d0b88 50%,#59271444);border-color:#b9643b;box-shadow:inset 0 0 14px #c46b3329}\n#ts-r10 .trace-tile h2{font-size:clamp(14px,1.47vw,27px);line-height:1.1;text-align:center;margin:0;white-space:normal;z-index:3}\n#ts-r10 .trace-art{width:100%;flex:1;min-height:0;display:flex;align-items:center;justify-content:center;overflow:hidden}\n#ts-r10 .trace-art img{width:100%;height:100%;object-fit:contain;mask-image:linear-gradient(to right,transparent,#000 8%,#000 92%,transparent),linear-gradient(to bottom,transparent,#000 7%,#000 93%,transparent);mask-composite:intersect}\n#ts-r10 .trace-values{width:95%;min-height:clamp(43px,5.2vh,74px);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:1px;text-align:center;padding:4px 3px;clip-path:polygon(0 9px,9px 0,calc(100% - 9px) 0,100% 9px,100% calc(100% - 9px),calc(100% - 9px) 100%,9px 100%,0 calc(100% - 9px));border-color:#a86135;background:#2e190b55}\n#ts-r10 .trace-value{border:0;background:none;color:#fff3df;padding:0 3px;font-size:clamp(13px,1.37vw,25px);font-weight:700;line-height:1.15;cursor:pointer;max-width:100%;overflow-wrap:anywhere;user-select:text}\n#ts-r10 .trace-value:hover,#ts-r10 .trace-value:focus-visible{color:#ffca69;text-shadow:0 0 8px #ff8e36}\n#ts-r10 .trace-value:disabled{color:#b4a195;cursor:default}\n#ts-r10 .trace-value[data-kind=positive]{color:#8cff8a}\n#ts-r10 .trace-value[data-kind=negative]{color:#ffb49f}\n#ts-r10 .trace-tile[data-id=mac] .trace-value{font-size:clamp(12px,1.22vw,23px)}\n#ts-r10 .trace-tile[data-id=seen] h2{font-size:clamp(12px,1.27vw,24px)}\n#ts-r10 .trace-tile[data-id=device] .trace-value,#ts-r10 .trace-tile[data-id=switch] .trace-value{font-size:clamp(12px,1.23vw,23px)}\n#ts-r10 .trace-toast{position:fixed;bottom:2vh;left:50%;transform:translateX(-50%);z-index:20;background:#1a110c;border:1px solid #e99745;padding:10px 20px;border-radius:8px;max-width:90vw;box-shadow:0 0 20px #000b;font-size:16px;text-align:center}\n#ts-r10 .trace-samples{font-size:clamp(11px,.88vw,16px);color:#cfad94;white-space:normal}\n#ts-r10 .trace-samples button{padding:0 3px;background:none;border:0;color:#ffcf8e;text-decoration:underline;cursor:pointer}\n#ts-r10 .trace-samples button:hover{color:white}\n@media (max-width:1050px){ #ts-r10 .trace-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}\n#ts-r10 .trace-tile{height:240px;padding:10px}\n#ts-r10 .trace-feedback{max-width:100%;text-align:left}\n#ts-r10 .trace-form{margin:0 0 16px}\n#ts-r10 .trace-panel{padding:18px}\n#ts-r10 .trace-tile h2{font-size:17px}\n#ts-r10 .trace-value{font-size:17px!important}\n#ts-r10 .trace-head{margin:10px 0 18px}\n#ts-r10 .trace-brand{font-size:clamp(23px,3vw,40px)}}\n@media (max-width:620px){ #ts-r10{padding:12px 12px 40px}\n#ts-r10 .trace-head{align-items:flex-start;flex-wrap:wrap}\n#ts-r10 .solar-clock{padding:7px 10px;gap:8px}\n#ts-r10 .solar-clock svg{width:30px}\n#ts-r10 .solar-clock .clock-values{padding-left:8px}\n#ts-r10 .trace-form{grid-template-columns:1fr 85px;gap:7px}\n#ts-r10 .trace-form label{padding:0 10px;gap:5px}\n#ts-r10 .trace-form svg{width:18px}\n#ts-r10 .trace-panel{padding:12px}\n#ts-r10 .trace-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}\n#ts-r10 .trace-tile{height:195px;padding:8px 5px}\n#ts-r10 .trace-tile h2{font-size:14px}\n#ts-r10 .trace-value{font-size:13px!important}\n#ts-r10 .trace-panel h1{font-size:20px}\n#ts-r10 .trace-feedback{font-size:12px}\n#ts-r10 .trace-panel-head{gap:7px}\n#ts-r10 .trace-samples{font-size:11px}}\n#ts-r10[hidden],#ts-r10 [hidden],#ts-return[hidden]{display:none!important}\n#ts-r10{position:fixed;inset:0;z-index:2147482000;overflow:auto;box-sizing:border-box;margin:0;color:#fff3e4;font-family:\'Segoe UI\',Arial,sans-serif;line-height:1.3;background:radial-gradient(ellipse at 68% 4%,#672712,#180f13 36%,#090708 80%);isolation:isolate;text-align:left}\n#ts-r10:before,#ts-r10:after{content:\'\';position:absolute;left:0;right:0;pointer-events:none;z-index:-1}#ts-r10:before{top:0;height:28vh;background:url("/static/portsec2-trace-solar-r10/background-0.webp") center top/100% auto no-repeat;mask-image:linear-gradient(to bottom,#000 22%,transparent 100%);-webkit-mask-image:linear-gradient(to bottom,#000 22%,transparent 100%)}#ts-r10:after{bottom:0;height:12vh;background:url("/static/portsec2-trace-solar-r10/background-1.webp") center bottom/100% 100% no-repeat;mask-image:linear-gradient(to bottom,transparent,#000 30%);-webkit-mask-image:linear-gradient(to bottom,transparent,#000 30%)}\n#ts-r10 *,#ts-r10 *:before,#ts-r10 *:after{box-sizing:border-box}#ts-r10 a{color:inherit;text-decoration:none}#ts-r10 button,#ts-r10 select,#ts-r10 input{font-family:inherit}#ts-r10 svg{display:block;fill:none;stroke:currentColor;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round}#ts-r10 button:focus-visible,#ts-r10 a:focus-visible,#ts-r10 select:focus-visible{outline:2px solid #ffd391;outline-offset:-3px}\n#ts-r10 .trace-form{grid-template-columns:minmax(120px,20%) minmax(0,1fr) clamp(85px,14vw,255px)}#ts-r10 .ts-select{width:100%;min-width:0;background:#21120cdb;color:#ffefdb;font-size:clamp(13px,1.1vw,20px);padding:0 12px;border:1px solid #bd713e;border-radius:4px}#ts-r10 select option{background:#24140c;color:#fff3e4}#ts-r10 .trace-feedback{display:flex;align-items:center;gap:10px;flex-wrap:wrap;justify-content:flex-end;max-width:65%}#ts-r10 .ts-legacy,#ts-return{font:inherit;font-size:13px;border:0;background:transparent;color:#ffca8c;cursor:pointer;text-decoration:underline}#ts-return{position:fixed;bottom:12px;right:12px;z-index:2147482000;padding:8px 12px;background:#24140c;color:#fff0d4;border:1px solid #b9643b;border-radius:6px}#ts-r10 .trace-value{appearance:none;display:block;width:auto;border:0;min-height:0;box-shadow:none;text-transform:none;text-decoration:none}#ts-r10 .trace-value:disabled{opacity:1}#ts-r10 .trace-art img{display:block;max-width:100%;max-height:100%}#ts-r10 .trace-form button:disabled{opacity:.55;cursor:not-allowed}#ts-r10 .trace-panel-head .ts-match{max-width:100%;padding:5px;border:1px solid #a86135;background:#21120c;color:#ffefdb}#ts-r10 .trace-toast{z-index:2147482001}#ts-r10 .ts-error{color:#ffb6a1;white-space:pre-wrap;overflow-wrap:anywhere}#ts-r10 .trace-panel h1{color:#fff3e4}#ts-r10 .trace-tile h2{color:#fff3e4}#ts-r10 .trace-form input{margin:0;padding:0;box-shadow:none}#ts-r10 .trace-form label{margin:0}#ts-r10 .trace-form button{margin:0}#ts-r10 .trace-grid{align-items:stretch}#ts-r10 .trace-tile[data-id=status] .trace-value[data-kind=positive]{color:#8cff8a}\n@media(max-width:620px){ #ts-r10 .trace-form{grid-template-columns:minmax(0,1fr) 85px}#ts-r10 .ts-select{grid-column:1/-1;min-height:42px}#ts-r10 .trace-feedback{max-width:100%;justify-content:flex-start}#ts-r10:before{background-size:auto 30vh}#ts-r10:after{background-size:auto 20vh}}\n\n</style>\n<main aria-label="TRACE CORE" class="trace" data-trace-solar="R10" hidden="" id="ts-r10"><header class="trace-head"><a aria-label="TRACE CORE — вернуться на главный экран" class="trace-brand" href="/" title="На главный экран"><svg aria-hidden="true" viewbox="0 0 24 24"><path d="m12 2 10 6-10 6L2 8l10-6Zm-10 11 10 6 10-6M2 18l10 6 10-6"></path></svg><span>TRACE <b>CORE</b></span></a><a data-portsec-home="r11" class="solar-frame" href="/" style="padding:10px 18px;color:#ffe3ad;text-decoration:none;white-space:nowrap;font-weight:700;font-size:clamp(13px,1vw,18px)" aria-label="Выход на главную страницу">← На главную</a><div class="solar-clock solar-frame"><svg aria-hidden="true" viewbox="0 0 80 80"><circle cx="40" cy="40" r="32" stroke-dasharray="30 4 20 4"></circle><circle cx="40" cy="40" r="23"></circle><path d="M40 1v9m0 60v9M1 40h9m60 0h9M40 25v15l12 6"></path></svg><div><strong>CHRONO CORE</strong><small>Локальное время</small></div><div class="clock-values"><time id="ts-time">--:--:--</time><small id="ts-date"></small></div></div></header><form aria-label="Поиск в ядре" class="trace-form" id="ts-query-form"><select aria-label="Объект поиска" class="ts-select solar-frame" id="ts-site"></select><label class="solar-frame"><svg aria-hidden="true" viewbox="0 0 24 24"><circle cx="10" cy="10" r="7"></circle><path d="m15 15 7 7"></path></svg><input aria-label="IP-адрес или MAC-адрес" autocomplete="off" id="ts-query" maxlength="64" name="query" placeholder="Введите IP-адрес или MAC-адрес…" required="" spellcheck="false"/></label><button class="solar-frame" id="ts-submit" type="submit">Найти</button></form><section class="trace-panel solar-frame"><div class="trace-panel-head"><h1><svg aria-hidden="true" viewbox="0 0 24 24"><rect height="7" rx="2" width="18" x="3" y="3"></rect><rect height="7" rx="2" width="18" x="3" y="14"></rect><path d="M6 6.5h2M6 17.5h2M14 6.5h4M14 17.5h4"></path></svg>Карточка устройства</h1><div class="trace-feedback" id="ts-feedback" role="status"><span id="ts-message">Введите IP или MAC</span><select aria-label="Совпадение" class="ts-match" hidden="" id="ts-matches"></select><button class="ts-legacy" id="ts-legacy" type="button">Исходный вывод</button></div></div><div class="trace-grid" id="ts-grid"><article class="trace-tile solar-frame" data-id="site"><h2>Объект</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/site.webp"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article><article class="trace-tile solar-frame" data-id="core"><h2>Ядро</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/core.webp"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article><article class="trace-tile solar-frame" data-id="switch"><h2>Коммутатор</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/switch.webp"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article><article class="trace-tile solar-frame" data-id="device"><h2>Устройство</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/unknown.svg"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article><article class="trace-tile solar-frame" data-id="port"><h2>Порт</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/port.webp"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article><article class="trace-tile solar-frame" data-id="mac"><h2>MAC-адрес</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/mac.webp"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article><article class="trace-tile solar-frame" data-id="vlan"><h2>VLAN</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/vlan.webp"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article><article class="trace-tile solar-frame" data-id="vendor"><h2>Производитель</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/genericVendor.svg"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article><article class="trace-tile solar-frame" data-id="status"><h2>Статус</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/neutralStatus.svg"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article><article class="trace-tile solar-frame" data-id="seen"><h2>Последний раз в сети</h2><div class="trace-art"><img alt="" src="/static/portsec2-trace-solar-r10/seen.webp"/></div><div class="trace-values solar-frame"><button class="trace-value" disabled="" title="Нет данных" type="button">—</button></div></article></div></section><div class="trace-toast" hidden="" id="ts-toast" role="status"></div></main>\n<div id="ts-data" hidden data-searched="{{ 1 if searched else 0 }}" data-failed="{{ failed_count|default(0)|int }}" data-checked="{{ checked|default(0)|int }}" data-error="{{ 1 if error else 0 }}">\n{% for row in rows|default([], true) %}<div data-row="full" data-site-label="{{ row.site_label|default(\'\', true)|forceescape }}" data-host="{{ row.host|default(\'\', true)|forceescape }}" data-switch-ip="{{ row.switch_ip|default(\'\', true)|forceescape }}" data-switch-name="{{ row.switch_name|default(\'\', true)|forceescape }}" data-switch="{{ row.switch|default(\'\', true)|forceescape }}" data-ip="{{ row.ip|default(\'\', true)|forceescape }}" data-mac="{{ row.mac|default(\'\', true)|forceescape }}" data-vlan="{{ row.vlan|default(\'\', true)|forceescape }}" data-endpoint-port="{{ row.endpoint_port|default(\'\', true)|forceescape }}" data-l2-port="{{ row.l2_port|default(\'\', true)|forceescape }}" data-port="{{ row.port|default(\'\', true)|forceescape }}" data-l3-interface="{{ row.l3_interface|default(\'\', true)|forceescape }}"></div>{% endfor %}\n{% for row in l2_only_rows|default([], true) %}<div data-row="l2" data-site-label="{{ row.site_label|default(\'\', true)|forceescape }}" data-host="{{ row.host|default(\'\', true)|forceescape }}" data-switch-ip="{{ row.switch_ip|default(\'\', true)|forceescape }}" data-switch-name="{{ row.switch_name|default(\'\', true)|forceescape }}" data-switch="{{ row.switch|default(\'\', true)|forceescape }}" data-ip="{{ row.ip|default(\'\', true)|forceescape }}" data-mac="{{ row.mac|default(\'\', true)|forceescape }}" data-vlan="{{ row.vlan|default(\'\', true)|forceescape }}" data-endpoint-port="{{ row.endpoint_port|default(\'\', true)|forceescape }}" data-l2-port="{{ row.l2_port|default(\'\', true)|forceescape }}" data-port="{{ row.port|default(\'\', true)|forceescape }}" data-l3-interface="{{ row.l3_interface|default(\'\', true)|forceescape }}"></div>{% endfor %}\n</div>\n<button type="button" hidden id="ts-return">TRACE CORE — новый вид</button>\n<script src="/static/portsec2-trace-solar-r10/trace.js" defer></script>\n</body>\n</html>\n'


AUDIT_PAGE = r"""
<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PortSec — журнал</title>
<style>
body {
    margin: 0;
    padding: 32px 16px;
    color: #eef0f5;
    background: #10141c;
    font-family: Arial, sans-serif;
}
.card {
    max-width: 1200px;
    margin: auto;
    padding: 24px;
    border: 1px solid #303a49;
    border-radius: 16px;
    background: #1a202a;
}
.head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
}
a {
    padding: 10px 14px;
    border: 1px solid #3b4555;
    border-radius: 9px;
    color: #eef0f5;
    background: #18212d;
    text-decoration: none;
}
.wrap {
    margin-top: 18px;
    overflow-x: auto;
}
table {
    width: 100%;
    border-collapse: collapse;
}
th, td {
    padding: 10px;
    border: 1px solid #303a49;
    text-align: center;
    vertical-align: middle;
}
th {
    background: #303a49;
}
code {
    color: #aee9df;
}
</style>
</head>
<body>
<div class="card">
    <div class="head">
        <div>
            <h1>Журнал PortSec</h1>
            <div>Последние {{ events|length }} событий</div>
        </div>
        <a href="/">Вернуться к поиску</a>
    </div>
    <div class="wrap">
    <table>
        <thead>
        <tr>
            <th>Время</th>
            <th>Событие</th>
            <th>Статус</th>
            <th>Площадка</th>
            <th>MAC</th>
            <th>Коммутатор</th>
            <th>Порт</th>
            <th>Vendor</th>
            <th>Клиент</th>
        </tr>
        </thead>
        <tbody>
        {% for event in events %}
        <tr>
            <td>{{ event.created_at }}</td>
            <td>{{ event.event }}</td>
            <td>{{ event.status }}</td>
            <td>{{ event.site or "—" }}</td>
            <td><code>{{ event.mac or "—" }}</code></td>
            <td>{{ event.switch_name or "—" }}</td>
            <td>{{ event.port or "—" }}</td>
            <td>{{ event.vendor or "—" }}</td>
            <td>{{ event.remote_addr or "—" }}</td>
        </tr>
        {% else %}
        <tr><td colspan="9">Журнал пока пуст.</td></tr>
        {% endfor %}
        </tbody>
    </table>
    </div>
</div>
</body>
</html>
"""


def _file_signature(path):
    stat_result = Path(path).stat()
    return (
        int(stat_result.st_mtime_ns),
        int(stat_result.st_size),
    )


def read_yaml(path):
    path = Path(path)
    signature = _file_signature(path)
    key = str(path)

    with CACHE_LOCK:
        cached = YAML_CACHE.get(key)
        if cached and cached.get("signature") == signature:
            return cached["value"]

    with path.open(
        "r",
        encoding="utf-8",
    ) as stream:
        data = yaml.safe_load(stream) or {}

    with CACHE_LOCK:
        YAML_CACHE[key] = {
            "signature": signature,
            "value": data,
        }

    return data


def ensure_runtime():
    RUNTIME.mkdir(
        parents=True,
        exist_ok=True,
    )


def initialize_audit():
    ensure_runtime()

    with AUDIT_LOCK:
        connection = sqlite3.connect(
            str(AUDIT_DB),
            timeout=10,
        )

        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    event TEXT NOT NULL,
                    status TEXT NOT NULL,
                    site TEXT,
                    mac TEXT,
                    switch_name TEXT,
                    port TEXT,
                    vendor TEXT,
                    remote_addr TEXT,
                    details TEXT NOT NULL
                )
                """
            )
            connection.commit()
        finally:
            connection.close()


def write_audit(
    event,
    status,
    site="",
    mac="",
    switch_name="",
    port="",
    vendor="",
    remote_addr="",
    details=None,
):
    initialize_audit()

    payload = json.dumps(
        details or {},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )

    with AUDIT_LOCK:
        connection = sqlite3.connect(
            str(AUDIT_DB),
            timeout=10,
        )

        try:
            connection.execute(
                """
                INSERT INTO audit_events (
                    created_at,
                    event,
                    status,
                    site,
                    mac,
                    switch_name,
                    port,
                    vendor,
                    remote_addr,
                    details
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.now().strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    str(event),
                    str(status),
                    str(site or ""),
                    str(mac or ""),
                    str(switch_name or ""),
                    str(port or ""),
                    str(vendor or ""),
                    str(remote_addr or ""),
                    payload,
                ),
            )
            connection.commit()
        finally:
            connection.close()


def safe_write_audit(*args, **kwargs):
    try:
        write_audit(*args, **kwargs)
    except Exception:
        pass



# ACTIONS-53: Cisco violation acknowledgement/suppression.
# A successful Cisco violation PORT SECURITY action records the newest
# PSECURE_VIOLATION fingerprint observed during the live execution precheck.
# Historical log rows at or before that fingerprint stay hidden. A newer
# last_seen timestamp, or an increased event count within the same second,
# makes the violation visible/actionable again.
def cisco_violation_port_key(value):
    text = str(value or "").strip()
    replacements = (
        (r"^FastEthernet", "Fa"),
        (r"^GigabitEthernet", "Gi"),
        (r"^TenGigabitEthernet", "Te"),
        (r"^Ethernet", "Eth"),
    )
    for pattern, replacement in replacements:
        text = re.sub(pattern, replacement, text, flags=re.IGNORECASE)
    return text.lower()


def cisco_violation_identity(host, port, mac):
    try:
        compact = normalize_mac(str(mac or ""))
    except (TypeError, ValueError):
        return None
    if len(compact) != 12:
        return None
    host_key = str(host or "").strip().lower()
    port_key = cisco_violation_port_key(port)
    if not host_key or not port_key:
        return None
    return host_key, port_key, compact


def cisco_violation_timestamp_from_raw(raw):
    parts = re.split(
        r"%PORT_SECURITY-\d+-PSECURE_VIOLATION:",
        str(raw or ""),
        maxsplit=1,
        flags=re.IGNORECASE,
    )
    if len(parts) < 2:
        return ""
    return parts[0].strip()[:100]


def initialize_cisco_violation_ack():
    ensure_runtime()
    with AUDIT_LOCK:
        connection = sqlite3.connect(str(AUDIT_DB), timeout=10)
        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS cisco_violation_ack (
                    host TEXT NOT NULL,
                    port TEXT NOT NULL,
                    mac TEXT NOT NULL,
                    switch_name TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    acknowledged_at TEXT NOT NULL,
                    PRIMARY KEY (host, port, mac)
                )
                """
            )
            connection.commit()
        finally:
            connection.close()


def read_cisco_violation_ack(host, port, mac):
    identity = cisco_violation_identity(host, port, mac)
    if identity is None:
        return None
    initialize_cisco_violation_ack()
    with AUDIT_LOCK:
        connection = sqlite3.connect(str(AUDIT_DB), timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            row = connection.execute(
                """
                SELECT host, port, mac, switch_name, last_seen,
                       event_count, acknowledged_at
                FROM cisco_violation_ack
                WHERE host = ? AND port = ? AND mac = ?
                """,
                identity,
            ).fetchone()
        finally:
            connection.close()
    return dict(row) if row is not None else None


def cisco_violation_should_suppress(ack, record):
    if not ack:
        return False
    observed_last_seen = str(record.get("last_seen", "") or "").strip()
    acknowledged_last_seen = str(ack.get("last_seen", "") or "").strip()
    if not observed_last_seen or observed_last_seen != acknowledged_last_seen:
        return False
    try:
        observed_count = max(0, int(record.get("event_count", 0) or 0))
        acknowledged_count = max(0, int(ack.get("event_count", 0) or 0))
    except (TypeError, ValueError):
        return False
    # If IOS rotates older matching lines out of the ring buffer, event_count
    # can decrease while the newest event is still the same. Keep it hidden.
    # If a new event lands in the same second, the count increases: show it.
    return observed_count <= acknowledged_count


def cisco_violation_is_suppressed(device, record):
    ack = read_cisco_violation_ack(
        device.get("host", ""),
        record.get("port", ""),
        record.get("mac", ""),
    )
    return cisco_violation_should_suppress(ack, record)


def acknowledge_cisco_violation(target, result):
    vendor = str(target.get("vendor", "")).strip().lower()
    action_id = str(target.get("action_id", "")).strip().lower()
    entry_type = str(target.get("entry_type", "")).strip().lower()
    if (
        vendor != "cisco"
        or action_id != "cisco_portsec"
        or entry_type not in {
            "violation",
            "port-security-violation",
            "psecure_violation",
        }
        or not bool(result.get("changed", False))
        or not bool(result.get("saved", False))
    ):
        return False

    identity = cisco_violation_identity(
        target.get("host", ""),
        target.get("port", ""),
        target.get("mac", ""),
    )
    if identity is None:
        return False

    snapshot = result.get("before_snapshot") or {}
    matches = snapshot.get("violation_matches") or result.get("violation_matches") or []
    matching = []
    for item in matches:
        item_identity = cisco_violation_identity(
            target.get("host", ""),
            item.get("port", ""),
            item.get("mac", ""),
        )
        if item_identity == identity:
            matching.append(item)
    if not matching:
        return False

    last_seen = cisco_violation_timestamp_from_raw(matching[-1].get("raw", ""))
    if not last_seen:
        return False
    event_count = len(matching)

    initialize_cisco_violation_ack()
    with AUDIT_LOCK:
        connection = sqlite3.connect(str(AUDIT_DB), timeout=10)
        try:
            connection.execute(
                """
                INSERT OR REPLACE INTO cisco_violation_ack (
                    host, port, mac, switch_name, last_seen,
                    event_count, acknowledged_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    identity[0],
                    identity[1],
                    identity[2],
                    str(target.get("switch", "")),
                    last_seen,
                    int(event_count),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
            connection.commit()
        finally:
            connection.close()

    result["violation_acknowledged"] = True
    result["violation_ack"] = {
        "last_seen": last_seen,
        "event_count": int(event_count),
    }
    return True



# ACTIONS-54: Huawei PORTSECSTATICFLP acknowledgement/suppression.
# A successful Huawei static-flap PORT SECURITY action records the exact
# search fingerprint that created the signed action token. Historical logbuffer
# rows at or before that fingerprint stay hidden. A newer last_seen timestamp,
# or an increased event count within the same timestamp, makes the event visible
# and actionable again.
def huawei_static_flap_port_key(value):
    text = str(value or "").strip()
    text = re.sub(r"^Ethernet", "Eth", text, flags=re.IGNORECASE)
    return text.lower()


def huawei_static_flap_identity(host, port, mac, vlan):
    try:
        compact = normalize_mac(str(mac or ""))
    except (TypeError, ValueError):
        return None
    if len(compact) != 12:
        return None
    host_key = str(host or "").strip().lower()
    port_key = huawei_static_flap_port_key(port)
    vlan_key = str(vlan or "").strip()
    if not host_key or not port_key or not vlan_key:
        return None
    return host_key, port_key, compact, vlan_key


def initialize_huawei_static_flap_ack():
    ensure_runtime()
    with AUDIT_LOCK:
        connection = sqlite3.connect(str(AUDIT_DB), timeout=10)
        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS huawei_static_flap_ack (
                    host TEXT NOT NULL,
                    port TEXT NOT NULL,
                    mac TEXT NOT NULL,
                    vlan TEXT NOT NULL,
                    switch_name TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    acknowledged_at TEXT NOT NULL,
                    PRIMARY KEY (host, port, mac, vlan)
                )
                """
            )
            connection.commit()
        finally:
            connection.close()


def read_huawei_static_flap_ack(host, port, mac, vlan):
    identity = huawei_static_flap_identity(host, port, mac, vlan)
    if identity is None:
        return None
    initialize_huawei_static_flap_ack()
    with AUDIT_LOCK:
        connection = sqlite3.connect(str(AUDIT_DB), timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            row = connection.execute(
                """
                SELECT host, port, mac, vlan, switch_name, last_seen,
                       event_count, acknowledged_at
                FROM huawei_static_flap_ack
                WHERE host = ? AND port = ? AND mac = ? AND vlan = ?
                """,
                identity,
            ).fetchone()
        finally:
            connection.close()
    return dict(row) if row is not None else None


def huawei_static_flap_should_suppress(ack, record):
    if not ack:
        return False
    observed_last_seen = str(record.get("last_seen", "") or "").strip()
    acknowledged_last_seen = str(ack.get("last_seen", "") or "").strip()
    if not observed_last_seen or observed_last_seen != acknowledged_last_seen:
        return False
    try:
        observed_count = max(0, int(record.get("event_count", 0) or 0))
        acknowledged_count = max(0, int(ack.get("event_count", 0) or 0))
    except (TypeError, ValueError):
        return False
    # Huawei logbuffer is a ring buffer. If older matching rows rotate out,
    # event_count may decrease while the newest event remains unchanged.
    # Keep that historical fingerprint hidden. If another event lands with the
    # same timestamp, event_count increases and the row becomes visible again.
    return observed_count <= acknowledged_count


def huawei_static_flap_is_suppressed(device, record):
    ack = read_huawei_static_flap_ack(
        device.get("host", ""),
        record.get("port", ""),
        record.get("mac", ""),
        record.get("vlan", ""),
    )
    return huawei_static_flap_should_suppress(ack, record)


def acknowledge_huawei_static_flap(target, result):
    vendor = str(target.get("vendor", "")).strip().lower()
    action_id = str(target.get("action_id", "")).strip().lower()
    entry_type = str(target.get("entry_type", "")).strip().lower()
    if (
        vendor != "huawei"
        or action_id != "huawei_phase2"
        or entry_type not in {"static-flap", "static_flap", "portsecstaticflp"}
        or not bool(result.get("phase1_completed", False))
        or not bool(result.get("saved", False))
    ):
        return False

    identity = huawei_static_flap_identity(
        target.get("host", ""),
        target.get("port", ""),
        target.get("mac", ""),
        target.get("vlan", ""),
    )
    if identity is None:
        return False

    last_seen = str(target.get("source_last_seen", "") or "").strip()
    try:
        event_count = max(0, int(target.get("source_event_count", 0) or 0))
    except (TypeError, ValueError):
        return False
    if not last_seen or event_count < 1:
        return False

    initialize_huawei_static_flap_ack()
    with AUDIT_LOCK:
        connection = sqlite3.connect(str(AUDIT_DB), timeout=10)
        try:
            connection.execute(
                """
                INSERT OR REPLACE INTO huawei_static_flap_ack (
                    host, port, mac, vlan, switch_name, last_seen,
                    event_count, acknowledged_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    identity[0],
                    identity[1],
                    identity[2],
                    identity[3],
                    str(target.get("switch", "")),
                    last_seen,
                    int(event_count),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
            connection.commit()
        finally:
            connection.close()

    result["huawei_static_flap_acknowledged"] = True
    result["huawei_static_flap_ack"] = {
        "last_seen": last_seen,
        "event_count": int(event_count),
    }
    return True


def read_audit(limit=200):
    initialize_audit()
    bounded_limit = max(
        1,
        min(int(limit), 500),
    )

    with AUDIT_LOCK:
        connection = sqlite3.connect(
            str(AUDIT_DB),
            timeout=10,
        )
        connection.row_factory = sqlite3.Row

        try:
            rows = connection.execute(
                """
                SELECT
                    created_at,
                    event,
                    status,
                    site,
                    mac,
                    switch_name,
                    port,
                    vendor,
                    remote_addr
                FROM audit_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (bounded_limit,),
            ).fetchall()
        finally:
            connection.close()

    return [
        dict(row)
        for row in rows
    ]


def _vault_cache_ttl():
    raw = os.environ.get(
        "PORTSEC_VAULT_CACHE_TTL",
        "15",
    )
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = 15
    return max(0, min(value, 300))


def _vault_signature():
    return (
        _file_signature(VAULT_FILE),
        _file_signature(VAULT_PASS_FILE),
    )


def load_password():
    ttl = _vault_cache_ttl()
    signature = _vault_signature()
    now = time.monotonic()

    if ttl > 0:
        with CACHE_LOCK:
            if (
                PASSWORD_CACHE.get("value")
                and PASSWORD_CACHE.get("signature") == signature
                and float(PASSWORD_CACHE.get("expires_at", 0.0)) > now
            ):
                PASSWORD_CACHE["hits"] += 1
                return PASSWORD_CACHE["value"]

    process = subprocess.run(
        [
            "/usr/bin/ansible-vault",
            "view",
            "--vault-password-file",
            str(VAULT_PASS_FILE),
            str(VAULT_FILE),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=20,
        check=False,
    )

    if process.returncode != 0:
        diagnostic = (
            process.stderr.strip()
            or process.stdout.strip()
        )
        raise RuntimeError(
            "Не удалось прочитать Ansible Vault: "
            + diagnostic
        )

    data = yaml.safe_load(process.stdout) or {}

    password = (
        data.get("ansible_password")
        or data.get("vault_switch_password")
    )

    if not isinstance(password, str) or not password:
        raise RuntimeError(
            "В Vault не найден ansible_password."
        )

    with CACHE_LOCK:
        PASSWORD_CACHE["misses"] += 1
        if ttl > 0:
            PASSWORD_CACHE["signature"] = signature
            PASSWORD_CACHE["expires_at"] = now + ttl
            PASSWORD_CACHE["value"] = password
        else:
            PASSWORD_CACHE["signature"] = None
            PASSWORD_CACHE["expires_at"] = 0.0
            PASSWORD_CACHE["value"] = None

    return password


def normalize_mac(value):
    compact = re.sub(
        r"[^0-9a-f]",
        "",
        value.lower(),
    )

    if len(compact) not in (4, 12):
        raise ValueError(
            "Введите полный MAC или последние "
            "четыре шестнадцатеричных символа."
        )

    return compact


def parse_entry(line):
    parts = line.split()

    if len(parts) >= 4:
        return {
            "vlan": parts[0],
            "mac": parts[1],
            "entry_type": parts[2],
            "port": parts[-1],
        }

    return {
        "vlan": "—",
        "mac": line or "—",
        "entry_type": "—",
        "port": "—",
    }



def mac_key(value):
    return re.sub(
        r"[^0-9a-f]",
        "",
        str(value).lower(),
    )

def build_arp_map(lines):
    arp_map = {}

    for line in lines:
        parts = str(line).split()

        if len(parts) < 4:
            continue

        if parts[0].lower() != "internet":
            continue

        key = mac_key(parts[3])

        if len(key) == 12:
            arp_map[key] = parts[1]

    return arp_map

def get_port_devices(device, port):
    arp_map = build_arp_map(
        device.get("arp_entries") or []
    )

    devices = []
    seen = set()

    for line in (
        device.get("all_mac_entries") or []
    ):
        entry = parse_entry(str(line))

        if entry["port"] != port:
            continue

        key = mac_key(entry["mac"])
        entry_type = str(
            entry.get("entry_type", "")
        ).strip().lower()

        identity = (
            key,
            str(entry["vlan"]),
            entry_type,
        )

        if len(key) != 12 or identity in seen:
            continue

        seen.add(identity)

        devices.append(
            {
                "vlan": entry["vlan"],
                "mac": entry["mac"],
                "entry_type": entry_type,
                "port": entry["port"],
                "ip": arp_map.get(
                    key,
                    "IP не определён",
                ),
            }
        )

    return devices


def adapter_for(device):
    vendor = str(
        device.get("vendor", "cisco")
    ).strip().lower()

    adapters = {
        "cisco": CISCO_ADAPTER,
        "extreme": EXTREME_ADAPTER,
        "huawei": HUAWEI_ADAPTER,
    }

    adapter = adapters.get(vendor)

    if adapter is None:
        raise ValueError(
            "Неизвестный vendor {!r} для {}.".format(
                vendor,
                device.get("name", "коммутатора"),
            )
        )

    if not adapter.is_file():
        raise RuntimeError(
            "Адаптер не найден: {}".format(adapter)
        )

    return adapter


def _t_yinyang_is_auth_error(msg):
    s = str(msg or "").lower()
    return any(k in s for k in ("permission denied","authentication failed","auth fail","bad password","invalid password","login incorrect","access denied","unable to authenticate","failed to authenticate","отказ авторизации","неверный пароль","ошибка авторизации"))

def _t_yinyang_candidates(device, legacy_password):
    # T_YINYANG_FALLBACK_V1
    base_user = str(device["user"])
    cands, seen = [], set()
    def add(sid, u, p):
        if not u or not p: return
        k = (str(u), str(p))
        if k not in seen:
            seen.add(k); cands.append((sid, str(u), str(p)))
    try:
        import portsec_unified_auth as ua
        if ua.is_configured():
            spec_cred = None
            try:
                import portsec_device_profiles as dp
                sp = dp.specific(device)
                if sp is not None: spec_cred = (base_user, sp[0])
            except Exception:
                pass
            for sid, u, p in ua.candidates_for_device(device, specific_cred=spec_cred):
                add(sid, u, p)
    except Exception:
        pass
    add(None, base_user, legacy_password)
    return cands

def _query_device_once(device, mac, user, password, adapter, vendor, started):
    command = [str(adapter), "--name", str(device["name"]), "--host", str(device["host"]), "--user", str(user), "--mac", mac, "--output", "-"]
    try:
        process = subprocess.run(command, input=password + "\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=180, check=False)
        payload = process.stdout.strip()
        if not payload:
            diagnostic = process.stderr.strip() or ("Адаптер завершился с кодом {}".format(process.returncode))
            return {"ok": False, "switch": str(device["name"]), "host": str(device["host"]), "vendor": vendor, "error": diagnostic, "elapsed_ms": int((time.monotonic() - started) * 1000), "command_count": 0}
        try:
            result = json.loads(payload)
        except ValueError:
            return {"ok": False, "switch": str(device["name"]), "host": str(device["host"]), "vendor": vendor, "error": "Адаптер вернул некорректный JSON.", "elapsed_ms": int((time.monotonic() - started) * 1000), "command_count": 0}
        result["vendor"] = vendor
        result["protected_ports"] = list(device.get("protected_ports") or [])
        result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        result["command_count"] = len(result.get("commands") or {})
        return result
    except subprocess.TimeoutExpired:
        return {"ok": False, "switch": str(device["name"]), "host": str(device["host"]), "vendor": vendor, "error": "Тайм-аут SSH.", "elapsed_ms": int((time.monotonic() - started) * 1000), "command_count": 0}
    except Exception as exc:
        return {"ok": False, "switch": str(device["name"]), "host": str(device["host"]), "vendor": vendor, "error": str(exc), "elapsed_ms": int((time.monotonic() - started) * 1000), "command_count": 0}

def query_device(device, mac, password):
    started = time.monotonic()
    adapter = adapter_for(device)
    vendor = str(device.get("vendor", "cisco")).strip().lower()
    cands = _t_yinyang_candidates(device, password)
    tried_secrets, last_res = [], None
    for idx, (sid, u, p) in enumerate(cands):
        tried_secrets.append(p)
        res = _query_device_once(device, mac, u, p, adapter, vendor, started)
        last_res = res
        if res.get("ok"):
            if sid:
                try:
                    import portsec_unified_auth as ua
                    ua.remember_slot(device.get("host"), sid)
                except Exception:
                    pass
            break
        if idx + 1 < len(cands) and _t_yinyang_is_auth_error(res.get("error")):
            continue
        break
    try:
        import portsec_unified_auth as ua
        last_res = ua.redact_all(last_res, tried_secrets)
    except Exception:
        pass
    return last_res

def port_is_explicitly_protected(
    protected_ports,
    port,
):
    normalized = str(port).strip().lower()

    return any(
        str(item).strip().lower() == normalized
        for item in (protected_ports or [])
    )


def make_diagnostic_token(
    device,
    port,
    device_count,
):
    payload = {
        "switch": str(
            device.get("switch", "")
        ),
        "host": str(
            device.get("host", "")
        ),
        "user": str(
            device.get("user", "")
        ),
        "vendor": str(
            device.get("vendor", "cisco")
        ).strip().lower(),
        "port": str(port),
        "device_count": max(
            0,
            int(device_count),
        ),
        "protected": port_is_explicitly_protected(
            device.get("protected_ports"),
            port,
        ),
    }

    if not all(
        payload[key]
        for key in (
            "switch",
            "host",
            "user",
            "vendor",
            "port",
        )
    ):
        return ""

    return DIAGNOSTIC_TOKEN_SERIALIZER.dumps(
        payload
    )


def load_diagnostic_token(token):
    try:
        payload = DIAGNOSTIC_TOKEN_SERIALIZER.loads(
            str(token),
            max_age=DIAGNOSTIC_TOKEN_MAX_AGE,
        )
    except BadData:
        raise ValueError(
            "Ссылка диагностики устарела. "
            "Обновите поиск."
        )

    if not isinstance(payload, dict):
        raise ValueError(
            "Некорректная ссылка диагностики."
        )

    required = (
        "switch",
        "host",
        "user",
        "vendor",
        "port",
        "device_count",
        "protected",
    )

    if any(
        key not in payload
        for key in required
    ):
        raise ValueError(
            "В ссылке диагностики не хватает данных."
        )

    if payload["vendor"] not in {
        "cisco",
        "extreme",
        "huawei",
    }:
        raise ValueError(
            "Некорректный vendor диагностики."
        )

    return payload



def make_action_token(
    device,
    entry,
    can_remove_blackhole,
    can_remove_sticky,
    can_remove_lockdown=False,
    can_recover_blackhole=False,
    can_recover_port_security=False,
):
    allowed_actions = []

    if can_remove_blackhole:
        allowed_actions.append("remove_blackhole")

    if can_remove_sticky:
        allowed_actions.append("remove_sticky")
        allowed_actions.append("relearn_sticky")

    if can_remove_lockdown:
        allowed_actions.append("remove_lockdown")

    if can_recover_blackhole:
        allowed_actions.append("recover_blackhole")

    vendor = str(
        device.get("vendor", "cisco")
    ).strip().lower()
    entry_type = str(
        entry.get("entry_type", "")
    ).strip().lower()

    if vendor not in {"huawei", "cisco", "extreme"}:
        return ""

    if vendor == "cisco":
        sticky_types = {
            "sticky",
            "securesticky",
            "secure-sticky",
            "secure_sticky",
        }
        violation_types = {
            "violation",
            "port-security-violation",
            "psecure_violation",
        }
        if entry_type in sticky_types | violation_types:
            if bool(entry.get("is_transit", False)):
                return ""
            if not re.fullmatch(
                r"(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Eth|Ethernet)\d+(?:/\d+){0,2}",
                str(entry.get("port", "")),
                re.IGNORECASE,
            ):
                return ""
            allowed_actions = ["cisco_portsec"]
        else:
            allowed_actions = []

    if vendor == "huawei":
        sticky_types = {
            "sticky",
            "security",
            "secure",
            "secure-dynamic",
            "secure_dynamic",
        }
        static_flap_types = {
            "static-flap",
            "static_flap",
            "portsecstaticflp",
        }
        if entry_type in sticky_types:
            if bool(entry.get("is_transit", False)) or not can_remove_sticky:
                return ""
            allowed_actions = [
                "huawei_phase1",
                "huawei_phase2",
            ]
        elif entry_type in static_flap_types:
            if bool(entry.get("is_transit", False)):
                return ""
            if not re.fullmatch(
                r"(?:Eth(?:ernet)?|GE|XGE|FE)\d+/\d+/\d+",
                str(entry.get("port", "")),
                re.IGNORECASE,
            ):
                return ""
            allowed_actions = [
                "huawei_phase1",
                "huawei_phase2",
            ]
        elif entry_type == "blackhole":
            allowed_actions = (
                ["remove_blackhole"]
                if can_remove_blackhole
                else []
            )
        else:
            allowed_actions = []

    if vendor == "extreme":
        if bool(entry.get("is_transit", False)):
            return ""
        allowed_actions = [
            "extreme_phase1",
            "extreme_phase2",
        "extreme_restart",
        ]

    if not allowed_actions:
        return ""

    port = str(entry.get("port", ""))
    protected = port_is_explicitly_protected(
        device.get("protected_ports"),
        port,
    )

    if protected:
        return ""

    payload = {
        "purpose": "port_action_v1",
        "switch": str(device.get("switch", "")),
        "host": str(device.get("host", "")),
        "user": str(device.get("user", "")),
        "vendor": vendor,
        "port": port,
        "mac": str(entry.get("mac", "")),
        "vlan": str(entry.get("vlan", "")),
        "entry_type": entry_type,
        "protected": False,
        "device_count": max(
            0,
            int(entry.get("device_count", 0)),
        ),
        "allowed_actions": allowed_actions,
        "source_last_seen": str(entry.get("last_seen", "") or ""),
        "source_event_count": max(0, int(entry.get("event_count", 0) or 0)),
    }

    required = (
        "switch",
        "host",
        "user",
        "vendor",
        "port",
        "mac",
        "vlan",
    )

    if any(not payload[key] for key in required):
        return ""

    return DIAGNOSTIC_TOKEN_SERIALIZER.dumps(payload)


def load_action_token(token):
    try:
        payload = DIAGNOSTIC_TOKEN_SERIALIZER.loads(
            str(token),
            max_age=DIAGNOSTIC_TOKEN_MAX_AGE,
        )
    except BadData:
        raise ValueError(
            "Ссылка действия устарела. Выполните поиск повторно."
        )

    if not isinstance(payload, dict):
        raise ValueError("Некорректная ссылка действия.")

    if payload.get("purpose") != "port_action_v1":
        raise ValueError(
            "Токен не предназначен для PortSec Actions."
        )

    required = (
        "switch",
        "host",
        "user",
        "vendor",
        "port",
        "mac",
        "vlan",
        "entry_type",
        "protected",
        "device_count",
        "allowed_actions",
    )
    if any(key not in payload for key in required):
        raise ValueError("В ссылке действия не хватает данных.")

    if payload["vendor"] not in {"huawei", "cisco", "extreme"}:
        raise ValueError("Некорректный vendor действия.")

    try:
        payload["device_count"] = max(
            0,
            int(payload["device_count"]),
        )
    except (TypeError, ValueError):
        raise ValueError(
            "Некорректное число устройств в ссылке действия."
        )

    allowed_actions = payload["allowed_actions"]
    if not isinstance(allowed_actions, list):
        raise ValueError(
            "Некорректный список разрешённых действий."
        )

    valid_actions = {
        "remove_blackhole",
        "remove_sticky",
        "remove_lockdown",
        "recover_blackhole",
        "relearn_sticky",
        "extreme_phase1",
        "extreme_phase2",
        "extreme_restart",
        "huawei_phase1",
        "huawei_phase2",
        "cisco_portsec",
    }
    if (
        not allowed_actions
        or any(action not in valid_actions for action in allowed_actions)
    ):
        raise ValueError("Некорректные разрешённые действия.")

    vendor = payload["vendor"]
    entry_type = str(payload["entry_type"]).strip().lower()

    if payload["vendor"] == "cisco":
        sticky_types = {
            "sticky",
            "securesticky",
            "secure-sticky",
            "secure_sticky",
        }
        violation_types = {
            "violation",
            "port-security-violation",
            "psecure_violation",
        }
        if allowed_actions != ["cisco_portsec"]:
            raise ValueError(
                "Для Cisco разрешено только действие PORT SECURITY."
            )
        if entry_type not in sticky_types | violation_types:
            raise ValueError(
                "Cisco PORT SECURITY разрешён только для sticky/violation-записи."
            )
        if not re.fullmatch(
            r"(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Eth|Ethernet)\d+(?:/\d+){0,2}",
            str(payload["port"]),
            re.IGNORECASE,
        ):
            raise ValueError(
                "Cisco PORT SECURITY разрешён только для физического access-порта."
            )

    if vendor == "huawei":
        sticky_types = {
            "sticky",
            "security",
            "secure",
            "secure-dynamic",
            "secure_dynamic",
        }
        static_flap_types = {
            "static-flap",
            "static_flap",
            "portsecstaticflp",
        }
        if entry_type in sticky_types | static_flap_types:
            if allowed_actions != ["huawei_phase1", "huawei_phase2"]:
                raise ValueError(
                    "Для Huawei Port Security разрешены только PHASE 1 / PHASE 2."
                )
            if not re.fullmatch(
                r"(?:Eth(?:ernet)?|GE|XGE|FE)\d+/\d+/\d+",
                str(payload["port"]),
                re.IGNORECASE,
            ):
                raise ValueError(
                    "Huawei PORT SECURITY разрешён только для физического GE/XGE/FE-порта."
                )
        elif entry_type == "blackhole":
            if allowed_actions != ["remove_blackhole"]:
                raise ValueError(
                    "Некорректное Huawei-действие для blackhole-записи."
                )
        else:
            raise ValueError(
                "Некорректный тип Huawei-записи для действия."
            )

    if vendor == "extreme":
        if allowed_actions != ["extreme_phase1", "extreme_phase2", "extreme_restart"]:
            raise ValueError(
                "Для Extreme разрешены только PHASE 1 / PHASE 2."
            )
        if not re.fullmatch(r"(?:\d+:)?\d+", str(payload["port"])):
            raise ValueError("Extreme PHASE разрешён только для физического порта.")

    if payload["protected"]:
        raise ValueError(
            "Управляющие действия запрещены для защищённого порта."
        )

    return payload


def query_port_diagnostics(
    target,
    password,
):
    ensure_runtime()

    if not DIAGNOSTICS_ADAPTER.is_file():
        raise RuntimeError(
            "Адаптер диагностики не найден: {}".format(
                DIAGNOSTICS_ADAPTER
            )
        )

    safe_name = re.sub(
        r"[^A-Za-z0-9_.-]",
        "_",
        str(target["switch"]),
    )
    output = RUNTIME / (
        "diagnostics-{}-{}-{}.json".format(
            os.getpid(),
            safe_name,
            os.urandom(4).hex(),
        )
    )

    command = [
        str(DIAGNOSTICS_ADAPTER),
        "--vendor",
        str(target["vendor"]),
        "--name",
        str(target["switch"]),
        "--host",
        str(target["host"]),
        "--user",
        str(target["user"]),
        "--port",
        str(target["port"]),
        "--device-count",
        str(target["device_count"]),
        "--output",
        str(output),
    ]

    if target["protected"]:
        command.append("--protected")

    try:
        process = subprocess.run(
            command,
            input=password + "\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=120,
            check=False,
        )

        if not output.exists():
            diagnostic = (
                process.stderr.strip()
                or process.stdout.strip()
                or (
                    "Адаптер диагностики завершился "
                    "с кодом {}".format(
                        process.returncode
                    )
                )
            )
            raise RuntimeError(diagnostic)

        with output.open(
            "r",
            encoding="utf-8",
        ) as stream:
            result = json.load(stream)

        if not isinstance(result, dict):
            raise RuntimeError(
                "Адаптер диагностики вернул "
                "некорректный JSON."
            )

        return result

    except subprocess.TimeoutExpired:
        raise RuntimeError(
            "Тайм-аут read-only диагностики."
        )

    finally:
        try:
            output.unlink()
        except OSError:
            pass




def make_action_execution_token(target, action_id):
    if action_id not in {
        "remove_sticky",
        "remove_lockdown",
        "recover_blackhole",
        "relearn_sticky",
        "cisco_portsec",
        "extreme_phase1",
        "extreme_phase2",
        "extreme_restart",
        "huawei_phase1",
        "huawei_phase2",
    }:
        return ""

    payload = {
        "purpose": "port_action_execute_v4",
        "action_id": str(action_id),
        "switch": str(target["switch"]),
        "host": str(target["host"]),
        "user": str(target["user"]),
        "vendor": str(target["vendor"]),
        "port": str(target["port"]),
        "mac": str(target["mac"]),
        "vlan": str(target["vlan"]),
        "entry_type": str(target["entry_type"]),
        "protected": bool(target.get("protected", False)),
        "device_count": max(
            0,
            int(target.get("device_count", 0)),
        ),
        "nonce": os.urandom(16).hex(),
        "source_last_seen": str(target.get("source_last_seen", "") or ""),
        "source_event_count": max(0, int(target.get("source_event_count", 0) or 0)),
    }

    vendor = payload["vendor"]
    entry_type = payload["entry_type"].strip().lower()

    if payload["protected"]:
        return ""

    if vendor == "cisco" and action_id == "cisco_portsec":
        if entry_type not in {
            "sticky",
            "securesticky",
            "secure-sticky",
            "secure_sticky",
            "violation",
            "port-security-violation",
            "psecure_violation",
        }:
            return ""
        if not re.fullmatch(
            r"(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Eth|Ethernet)\d+(?:/\d+){0,2}",
            str(payload["port"]),
            re.IGNORECASE,
        ):
            return ""
    elif vendor == "cisco":
        if (
            action_id not in {
                "remove_sticky",
                "relearn_sticky",
        "cisco_portsec",
            }
            or entry_type != "sticky"
        ):
            return ""
    elif vendor == "huawei":
        if action_id not in {
            "huawei_phase1",
            "huawei_phase2",
        } or entry_type not in {
            "sticky",
            "security",
            "secure",
            "secure-dynamic",
            "secure_dynamic",
            "static-flap",
            "static_flap",
            "portsecstaticflp",
        }:
            return ""
        if not re.fullmatch(
            r"(?:Eth(?:ernet)?|GE|XGE|FE)\d+/\d+/\d+",
            str(payload["port"]),
            re.IGNORECASE,
        ):
            return ""
    elif vendor == "extreme":
        if action_id not in {"extreme_phase1", "extreme_phase2", "extreme_restart"}:
            return ""
        if not re.fullmatch(r"(?:\d+:)?\d+", str(payload["port"])):
            return ""
    else:
        return ""

    return DIAGNOSTIC_TOKEN_SERIALIZER.dumps(payload)


def load_action_execution_token(token):
    try:
        payload = DIAGNOSTIC_TOKEN_SERIALIZER.loads(
            str(token),
            max_age=ACTION_EXECUTION_TOKEN_MAX_AGE,
        )
    except BadData:
        raise ValueError(
            "Подтверждение действия устарело. "
            "Выполните поиск и precheck повторно."
        )

    if not isinstance(payload, dict):
        raise ValueError("Некорректное подтверждение действия.")

    required = (
        "purpose",
        "action_id",
        "switch",
        "host",
        "user",
        "vendor",
        "port",
        "mac",
        "vlan",
        "entry_type",
        "protected",
        "device_count",
        "nonce",
    )
    if any(key not in payload for key in required):
        raise ValueError(
            "В подтверждении действия не хватает данных."
        )

    if payload["purpose"] != "port_action_execute_v4":
        raise ValueError(
            "Токен не предназначен для выполнения действия."
        )

    if payload["action_id"] not in {
        "remove_sticky",
        "remove_lockdown",
        "recover_blackhole",
        "relearn_sticky",
        "cisco_portsec",
        "extreme_phase1",
        "extreme_phase2",
        "extreme_restart",
        "huawei_phase1",
        "huawei_phase2",
    }:
        raise ValueError("Некорректное действие выполнения.")

    if payload["vendor"] not in {"huawei", "cisco", "extreme"}:
        raise ValueError("Некорректный vendor выполнения.")

    if bool(payload["protected"]):
        raise ValueError("Действие запрещено для protected-порта.")

    nonce = str(payload["nonce"])
    if not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ValueError("Некорректный nonce подтверждения.")

    vendor = payload["vendor"]
    action_id = payload["action_id"]
    entry_type = str(payload["entry_type"]).strip().lower()

    if vendor == "cisco" and action_id == "cisco_portsec":
        if entry_type not in {
            "sticky",
            "securesticky",
            "secure-sticky",
            "secure_sticky",
            "violation",
            "port-security-violation",
            "psecure_violation",
        }:
            raise ValueError(
                "Cisco PORT SECURITY разрешён только для sticky/violation-записи."
            )
        if not re.fullmatch(
            r"(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Eth|Ethernet)\d+(?:/\d+){0,2}",
            str(payload["port"]),
            re.IGNORECASE,
        ):
            raise ValueError(
                "Cisco PORT SECURITY разрешён только для физического access-порта."
            )
    elif vendor == "cisco":
        if (
            action_id not in {
                "remove_sticky",
                "relearn_sticky",
        "cisco_portsec",
            }
            or entry_type != "sticky"
        ):
            raise ValueError(
                "Некорректное Cisco-выполнение для sticky-записи."
            )
    elif vendor == "huawei":
        if action_id not in {
            "huawei_phase1",
            "huawei_phase2",
        } or entry_type not in {
            "sticky",
            "security",
            "secure",
            "secure-dynamic",
            "secure_dynamic",
            "static-flap",
            "static_flap",
            "portsecstaticflp",
        }:
            raise ValueError(
                "Для Huawei Port Security разрешены только PHASE 1 / PHASE 2."
            )
        if not re.fullmatch(
            r"(?:Eth(?:ernet)?|GE|XGE|FE)\d+/\d+/\d+",
            str(payload["port"]),
            re.IGNORECASE,
        ):
            raise ValueError(
                "Huawei PORT SECURITY разрешён только для физического GE/XGE/FE-порта."
            )
    elif vendor == "extreme":
        if action_id not in {"extreme_phase1", "extreme_phase2", "extreme_restart"}:
            raise ValueError("Для Extreme разрешены только PHASE 1 / PHASE 2.")
        if not re.fullmatch(r"(?:\d+:)?\d+", str(payload["port"])):
            raise ValueError("Extreme PHASE разрешён только для физического порта.")
    else:
        raise ValueError("Некорректное действие.")

    try:
        payload["device_count"] = max(
            0,
            int(payload["device_count"]),
        )
    except (TypeError, ValueError):
        raise ValueError(
            "Некорректное число устройств в подтверждении."
        )

    return payload


def claim_action_execution_token(token):
    ensure_runtime()
    claim_directory = RUNTIME / "action-token-claims"
    claim_directory.mkdir(parents=True, exist_ok=True)

    now = time.time()
    for candidate in claim_directory.iterdir():
        try:
            if now - candidate.stat().st_mtime > 86400:
                candidate.unlink()
        except OSError:
            pass

    digest = hashlib.sha256(
        str(token).encode("utf-8")
    ).hexdigest()
    claim_path = claim_directory / digest

    try:
        descriptor = os.open(
            str(claim_path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError:
        raise ValueError(
            "Это подтверждение уже использовано. "
            "Выполните поиск и precheck повторно."
        )

    try:
        os.write(
            descriptor,
            "{}\n".format(int(now)).encode("ascii"),
        )
    finally:
        os.close(descriptor)


@contextmanager
def action_execution_lock(target):
    ensure_runtime()
    lock_directory = RUNTIME / "action-locks"
    lock_directory.mkdir(parents=True, exist_ok=True)
    identity = "|".join(
        str(target.get(key, ""))
        for key in (
            "vendor",
            "switch",
            "port",
        )
    )
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    lock_path = lock_directory / (digest + ".lock")

    with lock_path.open("a+", encoding="utf-8") as stream:
        try:
            fcntl.flock(
                stream.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError:
            raise RuntimeError(
                "Для этого порта уже выполняется управляющее действие."
            )

        try:
            yield
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def check_restart_inventory(target):
    sites = read_yaml(DEVICES_FILE).get("cisco_sites") or {}
    matches = [d for devices in sites.values() for d in devices
               if str(d.get("host", "")) == str(target["host"])
               and str(d.get("name", "")) == str(target["switch"])
               and str(d.get("user", "")) == str(target["user"])
               and str(d.get("vendor", "")).lower() == "extreme"]
    if not matches or any(port_is_explicitly_protected(d.get("protected_ports"), target["port"]) for d in matches):
        raise ValueError("Extreme restart: порт отсутствует в Inventory или защищён.")
    core = read_yaml(CORE_DEVICES_FILE).get("core_devices") or []
    if any(str(d.get("host", "")) == str(target["host"]) for d in core):
        raise ValueError("Extreme restart: core device excluded.")


def query_port_action_precheck(
    target,
    action_id,
    password,
):
    ensure_runtime()

    direct_cisco_violation = (
        str(target.get("vendor", "")).strip().lower() == "cisco"
        and str(action_id).strip().lower() == "cisco_portsec"
        and str(target.get("entry_type", "")).strip().lower()
        in {"violation", "port-security-violation", "psecure_violation"}
    )
    direct_huawei_phase = (
        str(target.get("vendor", "")).strip().lower() == "huawei"
        and str(action_id).strip().lower() in {"huawei_phase1", "huawei_phase2"}
    )
    direct_extreme_restart = (str(target.get("vendor", "")).lower() == "extreme"
                              and action_id == "extreme_restart")
    if direct_extreme_restart:
        check_restart_inventory(target)
    action_adapter = (
        EXTREME_PHASE_EXECUTE_ADAPTER
        if direct_extreme_restart
        else CISCO_ONE_BUTTON_EXECUTE_ADAPTER
        if direct_cisco_violation
        else HUAWEI_PHASE_EXECUTE_ADAPTER
        if direct_huawei_phase
        else ACTION_ADAPTER
    )

    if not action_adapter.is_file():
        raise RuntimeError(
            "Адаптер действий не найден: {}".format(
                action_adapter
            )
        )

    safe_name = re.sub(
        r"[^A-Za-z0-9_.-]",
        "_",
        str(target["switch"]),
    )
    output = RUNTIME / (
        "action-precheck-{}-{}-{}.json".format(
            os.getpid(),
            safe_name,
            os.urandom(4).hex(),
        )
    )

    command = [
        str(action_adapter),
        "--vendor",
        str(target["vendor"]),
        "--action",
        str(action_id),
        "--name",
        str(target["switch"]),
        "--host",
        str(target["host"]),
        "--user",
        str(target["user"]),
        "--port",
        str(target["port"]),
        "--mac",
        str(target["mac"]),
        "--vlan",
        str(target["vlan"]),
        "--device-count",
        str(target.get("device_count", 0)),
        "--output",
        str(output),
    ]

    if direct_cisco_violation:
        command.extend([
            "--entry-type",
            "violation",
            "--precheck-only",
        ])
    elif direct_huawei_phase or direct_extreme_restart:
        command.append("--precheck-only")

    if target.get("protected", False):
        command.append("--protected")

    completed = None

    try:
        completed = subprocess.run(
            command,
            input=password + "\n",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=420,
            check=False,
        )

        if not output.is_file():
            raise RuntimeError(
                "Action-адаптер не создал JSON. "
                "rc={}; stderr={!r}".format(
                    completed.returncode,
                    completed.stderr[-1200:],
                )
            )

        with output.open(
            "r",
            encoding="utf-8",
        ) as stream:
            result = json.load(stream)

        if not isinstance(result, dict):
            raise RuntimeError(
                "Action-адаптер вернул JSON неправильного типа."
            )

        if (
            completed.returncode != 0
            or not result.get("ok", False)
            or not result.get("ready", False)
        ):
            raise RuntimeError(
                result.get("error")
                or "Live-precheck завершился с кодом {}".format(
                    completed.returncode
                )
            )

        return result

    except subprocess.TimeoutExpired:
        raise RuntimeError(
            "Live-precheck превысил допустимое время."
        )

    finally:
        try:
            output.unlink()
        except FileNotFoundError:
            pass



class PortActionExecutionError(RuntimeError):
    def __init__(self, message, result):
        RuntimeError.__init__(self, message)
        self.result = result if isinstance(result, dict) else {}


def query_port_action_execute(
    target,
    password,
):
    ensure_runtime()

    vendor = str(target["vendor"]).strip().lower()
    action_id = str(target["action_id"]).strip().lower()
    entry_type = str(target.get("entry_type", "")).strip().lower()

    if vendor == "extreme" and action_id == "extreme_restart":
        check_restart_inventory(target)
    if vendor == "cisco" and action_id == "cisco_portsec":
        execute_adapter = CISCO_ONE_BUTTON_EXECUTE_ADAPTER
    elif vendor == "huawei" and action_id in {"huawei_phase1", "huawei_phase2"}:
        execute_adapter = HUAWEI_PHASE_EXECUTE_ADAPTER
    elif vendor == "extreme" and action_id in {
        "extreme_phase1",
        "extreme_phase2",
        "extreme_restart",
    }:
        execute_adapter = EXTREME_PHASE_EXECUTE_ADAPTER
    elif vendor == "extreme" and action_id == "recover_blackhole":
        execute_adapter = EXTREME_RECOVER_ADAPTER
    else:
        adapters = {
            "huawei": EXECUTE_ADAPTER,
            "cisco": CISCO_EXECUTE_ADAPTER,
            "extreme": EXTREME_EXECUTE_ADAPTER,
        }
        execute_adapter = adapters.get(vendor)

    if execute_adapter is None:
        raise RuntimeError(
            "Для vendor {!r} исполнитель не определён.".format(vendor)
        )

    if not execute_adapter.is_file():
        raise RuntimeError(
            "Исполняющий адаптер не найден: {}".format(
                execute_adapter
            )
        )

    safe_name = re.sub(
        r"[^A-Za-z0-9_.-]",
        "_",
        str(target["switch"]),
    )
    output = RUNTIME / (
        "action-execute-{}-{}-{}.json".format(
            os.getpid(),
            safe_name,
            os.urandom(4).hex(),
        )
    )

    command = [
        str(execute_adapter),
        "--vendor",
        vendor,
        "--action",
        action_id,
        "--name",
        str(target["switch"]),
        "--host",
        str(target["host"]),
        "--user",
        str(target["user"]),
        "--port",
        str(target["port"]),
        "--mac",
        str(target["mac"]),
        "--vlan",
        str(target["vlan"]),
        "--device-count",
        str(target.get("device_count", 0)),
        "--output",
        str(output),
    ]

    if (
        vendor == "cisco"
        and action_id == "cisco_portsec"
        and entry_type
        in {"violation", "port-security-violation", "psecure_violation"}
    ):
        command.extend(["--entry-type", "violation"])

    if target.get("protected", False):
        command.append("--protected")

    try:
        with action_execution_lock(target):
            completed = subprocess.run(
                command,
                input=password + "\n",
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=1200,
                check=False,
            )

        if not output.is_file():
            raise RuntimeError(
                "Исполняющий адаптер не создал JSON. "
                "rc={}; stderr={!r}".format(
                    completed.returncode,
                    completed.stderr[-1800:],
                )
            )

        with output.open("r", encoding="utf-8") as stream:
            result = json.load(stream)

        if not isinstance(result, dict):
            raise RuntimeError(
                "Исполняющий адаптер вернул JSON неправильного типа."
            )

        if (
            completed.returncode != 0
            or not result.get("ok", False)
            or not result.get("completed", False)
        ):
            state = (
                "changed={}; bounced={}; relocked={}; "
                "verified={}; saved={}; postcheck={}".format(
                    bool(result.get("changed", False)),
                    bool(result.get("port_bounced", False)),
                    bool(result.get("relocked", False)),
                    bool(result.get("verified_before_save", False)),
                    bool(result.get("saved", False)),
                    bool(result.get("postcheck_ok", False)),
                )
            )
            rollback = result.get("rollback_result") or []
            rollback_text = (
                "; rollback=" + " | ".join(str(x) for x in rollback)
                if rollback else ""
            )
            raise PortActionExecutionError(
                (result.get("error") or "Действие не завершено")
                + "; status={}; uncertain={}; ".format(
                    result.get("status", "ERROR"),
                    bool(result.get("state_uncertain", False)),
                )
                + state
                + rollback_text,
                result,
            )

        return result

    except subprocess.TimeoutExpired:
        raise RuntimeError(
            "Выполнение действия превысило допустимое время."
        )

    finally:
        try:
            output.unlink()
        except FileNotFoundError:
            pass


def build_rows(results):
    rows = []
    found = 0
    transit_count = 0

    for device in results:
        switch = device.get(
            "switch",
            "—",
        )

        host = device.get(
            "host",
            "—",
        )

        blackhole = bool(
            device.get(
                "is_blackholed",
                False,
            )
        )

        if not device.get("ok", False):
            rows.append(
                {
                    "switch": switch,
                    "host": host,
                    "vlan": "—",
                    "mac": "—",
                    "entry_type": "—",
                    "port": "—",
                    "is_blackholed": blackhole,
                    "status": device.get(
                        "error",
                        "Ошибка подключения",
                    ),
                    "failed": True,
                    "diagnostic_token": "",
                    "copy_text": "",
                }
            )

            continue

        entries = list(
            device.get("mac_entries") or []
        )

        for line in (
            device.get("blackhole_entries") or []
        ):
            if line not in entries:
                entries.append(line)

        if not entries:
            continue

        # ACTIONS-13: one result row per physical port
        # Search may return the same MAC on multiple VLANs of one port
        # (for example Huawei voice+data hybrid ports).  The full list of
        # MAC/VLAN/type tuples is still built by get_port_devices(); only
        # duplicate outer cards for the same physical port are suppressed.
        seen_physical_ports = set()

        for line in entries:
            entry = parse_entry(
                str(line)
            )

            physical_port_key = str(
                entry.get("port", "")
            ).strip().lower()

            if (
                physical_port_key
                and physical_port_key != "—"
            ):
                if physical_port_key in seen_physical_ports:
                    continue
                seen_physical_ports.add(physical_port_key)

            port_devices = get_port_devices(
                device,
                entry["port"],
            )

            unique_mac_keys = {
                mac_key(
                    port_device.get("mac", "")
                )
                for port_device in port_devices
                if len(
                    mac_key(
                        port_device.get("mac", "")
                    )
                ) == 12
            }
            device_count = len(unique_mac_keys)
            port_entry_count = len(port_devices)

            row_vendor = str(
                device.get("vendor", "cisco")
            ).strip().lower()
            role_info = classify_port_role(
                row_vendor,
                entry["port"],
                port_devices,
                device.get("port_roles") or {},
            )
            is_transit = bool(role_info.get("is_transit", False))

            for port_device in port_devices:
                port_device["device_count"] = device_count

                port_entry_type = str(
                    port_device.get("entry_type", "")
                ).strip().lower()

                row_vendor = str(
                    device.get("vendor", "cisco")
                ).strip().lower()
                port_can_remove_blackhole = (
                    row_vendor == "huawei"
                    and port_entry_type == "blackhole"
                )
                port_can_remove_sticky = (
                    port_entry_type in {
                        "sticky",
                        "secure",
                        "security",
                        "secure-dynamic",
                        "secure_dynamic",
                    }
                )
                port_can_remove_lockdown = (
                    row_vendor == "extreme"
                    and port_entry_type == "lockdown"
                )
                port_can_recover_blackhole = (
                    row_vendor == "extreme"
                    and port_entry_type == "blackhole"
                )
                port_can_recover_port_security = (
                    row_vendor == "cisco"
                    and port_entry_type == "sticky"
                )

                if is_transit:
                    port_can_remove_blackhole = False
                    port_can_remove_sticky = False
                    port_can_remove_lockdown = False
                    port_can_recover_blackhole = False
                    port_can_recover_port_security = False

                port_device["is_transit"] = is_transit
                port_device["can_remove_blackhole"] = (
                    port_can_remove_blackhole
                )
                port_device["can_remove_sticky"] = (
                    port_can_remove_sticky
                )
                port_device["can_remove_lockdown"] = (
                    port_can_remove_lockdown
                )
                port_device["can_recover_blackhole"] = (
                    port_can_recover_blackhole
                )
                port_device["can_recover_port_security"] = (
                    port_can_recover_port_security
                )
                port_device["can_extreme_phases"] = (
                    row_vendor == "extreme"
                    and not is_transit
                )
                port_device["can_huawei_phases"] = (
                    row_vendor == "huawei"
                    and not is_transit
                    and port_entry_type in {
                        "sticky",
                        "security",
                        "secure",
                        "secure-dynamic",
                        "secure_dynamic",
                    }
                    and bool(
                        re.fullmatch(
                            r"(?:Eth(?:ernet)?|GE|XGE|FE)\d+/\d+/\d+",
                            str(port_device.get("port", "")),
                            re.IGNORECASE,
                        )
                    )
                )
                port_device["can_cisco_portsec"] = (
                    row_vendor == "cisco"
                    and not is_transit
                    and mac_key(port_device.get("mac", "")) == mac_key(entry.get("mac", ""))
                    and port_entry_type in {
                        "sticky",
                        "securesticky",
                        "secure-sticky",
                        "secure_sticky",
                    }
                    and bool(
                        re.fullmatch(
                            r"(?:Fa|FastEthernet|Gi|GigabitEthernet|Te|TenGigabitEthernet|Eth|Ethernet)\d+(?:/\d+){0,2}",
                            str(port_device.get("port", "")),
                            re.IGNORECASE,
                        )
                    )
                )
                port_device["action_token"] = (
                    make_action_token(
                        device,
                        port_device,
                        port_can_remove_blackhole,
                        port_can_remove_sticky,
                        port_can_remove_lockdown,
                        port_can_recover_blackhole,
                        port_can_recover_port_security,
                    )
                )

            phase_action_device = next(
                (
                    item
                    for item in port_devices
                    if item.get("action_token")
                    and (
                        item.get("can_extreme_phases")
                        or item.get("can_huawei_phases")
                        or item.get("can_cisco_portsec")
                    )
                ),
                None,
            )
            entry["device_count"] = device_count
            entry["port_entry_count"] = port_entry_count
            entry["port_devices"] = port_devices
            entry["phase_action_device"] = phase_action_device
            entry["is_transit"] = is_transit
            entry["port_role"] = role_info.get("role", "edge-candidate")
            entry["port_role_reason"] = role_info.get("reason", "")

            copy_lines = [
                "Коммутатор: {}".format(switch),
                "IP: {}".format(host),
                "MAC: {}".format(entry["mac"]),
                "VLAN: {}".format(entry["vlan"]),
                "Тип: {}".format(
                    entry["entry_type"]
                ),
                "Порт: {}".format(entry["port"]),
                "Уникальных MAC: {}".format(
                    entry["device_count"]
                ),
                "Записей MAC/VLAN/тип: {}".format(
                    entry["port_entry_count"]
                ),
            ]

            copy_lines.append(
                "Роль порта: {}{}".format(
                    entry["port_role"],
                    (" (" + entry["port_role_reason"] + ")")
                    if entry["port_role_reason"] else "",
                )
            )

            if is_transit:
                copy_lines.append(
                    "Транзитный порт: полный список MAC скрыт; "
                    "искомый MAC {} / VLAN {} / {}".format(
                        entry["mac"],
                        entry["vlan"],
                        entry.get("entry_type", "unknown"),
                    )
                )
            else:
                for port_device in port_devices:
                    copy_lines.append(
                        "{} / VLAN {} / {}".format(
                            port_device["mac"],
                            port_device["vlan"],
                            port_device.get(
                                "entry_type",
                                "unknown",
                            ),
                        )
                    )

            diagnostic_token = make_diagnostic_token(
                device,
                entry["port"],
                entry["device_count"],
            )

            normalized_type = str(
                entry.get("entry_type", "")
            ).strip().lower()

            raw_line = str(line).lower()

            can_remove_blackhole = (
                normalized_type == "blackhole"
                or "blackhole" in raw_line
                or " drop" in raw_line
            )

            can_remove_sticky = normalized_type in {
                "sticky",
                "secure",
                "security",
                "secure-dynamic",
                "secure_dynamic",
            }

            if is_transit:
                can_remove_blackhole = False
                can_remove_sticky = False

            action_token = make_action_token(
                device,
                entry,
                can_remove_blackhole,
                can_remove_sticky,
            )

            rows.append(
                {
                    "switch": switch,
                    "host": host,
                    **entry,
                    "is_blackholed": blackhole,
                    "status": (
                        "ТРАНЗИТ / TRUNK — изменяющие действия отключены"
                        if is_transit else ""
                    ),
                    "failed": False,
                    "diagnostic_token":
                        diagnostic_token,
                    "action_token":
                        action_token,
                    "can_remove_blackhole":
                        can_remove_blackhole,
                    "can_remove_sticky":
                        can_remove_sticky,
                    "copy_text": "\n".join(
                        copy_lines
                    ),
                }
            )

            found += 1

    minimum_counts = {}

    for row in rows:
        if row.get("failed") or row.get("is_transit"):
            continue

        key = mac_key(
            row.get("mac", "")
        )

        if len(key) != 12:
            continue

        count = int(
            row.get("device_count", 0)
        )
        current = minimum_counts.get(key)

        if current is None or count < current:
            minimum_counts[key] = count

    endpoint_rows = []
    transit_rows = []
    failed_rows = []

    for row in rows:
        if row.get("failed"):
            failed_rows.append(row)
            continue

        if row.get("is_transit"):
            transit_rows.append(row)
            continue

        key = mac_key(
            row.get("mac", "")
        )
        minimum = minimum_counts.get(key)

        if (
            len(key) == 12
            and minimum is not None
            and int(row.get("device_count", 0)) > minimum
        ):
            continue

        endpoint_rows.append(row)

    filtered_rows = endpoint_rows + transit_rows + failed_rows
    found = len(endpoint_rows)
    transit_count = len(transit_rows)

    return filtered_rows, found, transit_count




def load_core_devices():
    if not CORE_DEVICES_FILE.exists():
        return []

    config = read_yaml(CORE_DEVICES_FILE)
    devices = config.get("core_devices") or []

    if not isinstance(devices, list):
        raise RuntimeError(
            "core_devices.yml: core_devices должен быть списком."
        )

    if len(devices) > 12:
        raise RuntimeError("В INTEL PENTIUM разрешено не более 12 ядер.")

    normalized = []
    seen_sites = set()
    for item in devices:
        if not isinstance(item, dict):
            raise RuntimeError(
                "core_devices.yml содержит некорректную запись."
            )

        site = str(item.get("site", "")).strip().upper()
        if site not in CORE_SITE_LABELS:
            raise RuntimeError(
                "Неизвестная площадка ядра: {!r}.".format(site)
            )
        if site in seen_sites:
            raise RuntimeError(
                "Для площадки {} настроено больше одного ядра.".format(site)
            )
        seen_sites.add(site)

        for key in ("name", "host", "user", "vendor"):
            if not str(item.get(key, "")).strip():
                raise RuntimeError(
                    "В core_devices.yml отсутствует поле {} для {}.".format(
                        key, site
                    )
                )

        vendor = str(item.get("vendor", "")).strip().lower()
        expected_vendors = {
            "DM": "nxos",
            "ZH": "nxos",
            "NR": "cisco_ios_core",
        }
        supported_vendors = {"nxos", "cisco_ios_core"}
        if vendor not in supported_vendors:
            raise RuntimeError(
                "Vendor {!r} не поддержан в INTEL PENTIUM.".format(vendor)
            )
        expected_vendor = expected_vendors.get(site)
        if expected_vendor and vendor != expected_vendor:
            raise RuntimeError(
                "Для площадки {} ожидается vendor {}, получен {}.".format(
                    site, expected_vendor, vendor
                )
            )

        normalized.append(
            {
                "site": site,
                "site_label": CORE_SITE_LABELS[site],
                "name": str(item["name"]).strip(),
                "host": str(item["host"]).strip(),
                "user": str(item["user"]).strip(),
                "vendor": vendor,
            }
        )

    order = {"DM": 0, "ZH": 1, "NR": 2, "VLG": 3, "CBZ": 4, "MZH": 5}
    normalized.sort(key=lambda item: order.get(item["site"], 99))
    return normalized



def load_core_credentials():
    if not CORE_VAULT_FILE.is_file():
        raise RuntimeError(
            "Учетные данные INTEL PENTIUM еще не настроены. "
            "Запусти: sudo /opt/portsec/bin/portsec-core-add"
        )

    process = subprocess.run(
        [
            "/usr/bin/ansible-vault",
            "view",
            "--vault-password-file",
            str(VAULT_PASS_FILE),
            str(CORE_VAULT_FILE),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=20,
        check=False,
    )
    if process.returncode != 0:
        diagnostic = process.stderr.strip() or process.stdout.strip()
        raise RuntimeError(
            "Не удалось прочитать core Ansible Vault: " + diagnostic
        )

    data = yaml.safe_load(process.stdout) or {}
    credentials = data.get("core_credentials") or {}
    if not isinstance(credentials, dict):
        raise RuntimeError(
            "core_connection.yml: core_credentials должен быть словарем."
        )

    normalized = {}
    for site, item in credentials.items():
        site_key = str(site).strip().upper()
        if site_key not in CORE_SITE_LABELS or not isinstance(item, dict):
            continue
        user = str(item.get("user", "")).strip()
        password = item.get("password")
        if user and isinstance(password, str) and password:
            normalized[site_key] = {
                "user": user,
                "password": password,
            }
    return normalized

def core_adapter_for(device):
    vendor = str(device.get("vendor", "")).strip().lower()
    adapters = {
        "nxos": NXOS_CORE_ADAPTER,
        "cisco_ios_core": CISCO_IOS_CORE_ADAPTER,
    }
    adapter = adapters.get(vendor)
    if adapter is None:
        raise ValueError(
            "Неизвестный core vendor {!r}.".format(vendor)
        )
    if not adapter.is_file():
        raise RuntimeError(
            "Core adapter не найден: {}".format(adapter)
        )
    return adapter


def query_core_device(device, mac, password):
    ensure_runtime()
    safe_name = re.sub(
        r"[^A-Za-z0-9_.-]",
        "_",
        str(device["name"]),
    )
    output = RUNTIME / (
        "core-{}-{}-{}.json".format(
            os.getpid(), safe_name, os.urandom(4).hex()
        )
    )
    adapter = core_adapter_for(device)
    command = [
        str(adapter),
        "--name", str(device["name"]),
        "--host", str(device["host"]),
        "--user", str(device["user"]),
        "--mac", mac,
        "--output", str(output),
    ]

    try:
        process = subprocess.run(
            command,
            input=password + "\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=100,
            check=False,
        )
        if not output.exists():
            diagnostic = (
                process.stderr.strip()
                or process.stdout.strip()
                or "Core adapter завершился с кодом {}".format(process.returncode)
            )
            return {
                "ok": False,
                "switch": str(device["name"]),
                "host": str(device["host"]),
                "site": str(device["site"]),
                "site_label": str(device["site_label"]),
                "vendor": str(device["vendor"]),
                "error": diagnostic,
            }

        with output.open("r", encoding="utf-8") as stream:
            result = json.load(stream)
        result["site"] = str(device["site"])
        result["site_label"] = str(device["site_label"])
        result["vendor"] = str(device["vendor"])
        return result
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "switch": str(device["name"]),
            "host": str(device["host"]),
            "site": str(device["site"]),
            "site_label": str(device["site_label"]),
            "vendor": str(device["vendor"]),
            "error": "Тайм-аут SSH.",
        }
    except Exception as exc:
        return {
            "ok": False,
            "switch": str(device["name"]),
            "host": str(device["host"]),
            "site": str(device["site"]),
            "site_label": str(device["site_label"]),
            "vendor": str(device["vendor"]),
            "error": "{}: {}".format(type(exc).__name__, exc),
        }
    finally:
        try:
            output.unlink()
        except FileNotFoundError:
            pass


def lookup_endpoint_switch_ips(site, normalized_mac):
    """Read-only reuse of the normal PortSec search to identify endpoint switches.

    Returns {full_mac_key: [management_ip, ...]}.  Transit rows and failed
    switches are deliberately ignored: INTEL PENTIUM should show the endpoint
    switch IP, not merely another uplink/core hop.
    """
    site_key = str(site or '').strip().upper()
    if not site_key or not normalized_mac:
        return {}

    config = read_yaml(DEVICES_FILE)
    sites = config.get('cisco_sites') or {}
    devices = sites.get(site_key) or []
    if not devices:
        return {}

    valid_devices = []
    for item in devices:
        if not isinstance(item, dict):
            continue
        if not item.get('name') or not item.get('host') or not item.get('user'):
            continue
        valid_devices.append(item)
    if not valid_devices:
        return {}

    results, cache_generation = action92_get_switch_results(
        site_key, normalized_mac, valid_devices,
    )
    if results is None:
        password = load_password()
        workers = search_worker_count(len(valid_devices))
        results = []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(query_device, item, normalized_mac, password)
                for item in valid_devices
            ]
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception:
                    # Existing endpoint lookup is best-effort and read-only.
                    continue
        action92_put_switch_results(
            site_key, normalized_mac, valid_devices, results, cache_generation,
        )

    endpoint_rows, _found, _transit = build_rows(results)

    # ACTIONS-76: prefer real access match; if it does not exist,
    # use the real transit/FDB switch+port where the MAC is learned.
    candidates = {}
    for row in endpoint_rows:
        if row.get("failed"):
            continue

        key = mac_key(row.get("mac", ""))
        host = str(row.get("host", "")).strip()
        port = str(row.get("port", "")).strip()
        if len(key) != 12 or not host or host == "\u2014":
            continue
        if not port or port == "\u2014":
            continue

        kind = "transit" if row.get("is_transit") else "endpoint"
        buckets = candidates.setdefault(
            key,
            {"endpoint": [], "transit": []},
        )
        pair = (host, port)
        if pair not in buckets[kind]:
            buckets[kind].append(pair)

    mapping = {}
    for key, buckets in candidates.items():
        chosen_kind = "endpoint" if buckets["endpoint"] else "transit"
        chosen = buckets[chosen_kind]
        chosen.sort()
        mapping[key] = {
            "hosts": [pair[0] for pair in chosen],
            "ports": [pair[1] for pair in chosen],
            "source": chosen_kind,
        }

    return mapping

@app.after_request
def no_cache(response):
    if request.path == "/api/port-action-execute":
        action92_invalidate_all()
    response.headers["Cache-Control"] = (
        "no-store, no-cache, "
        "must-revalidate, max-age=0"
    )

    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["X-Content-Type-Options"] = (
        "nosniff"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = (
        "same-origin"
    )

    return response




@app.route(
    "/core-lookup",
    methods=["GET", "POST"],
)
def core_lookup():
    # ACTIONS-129: route modal uses the existing endpoint, no redirect/new nginx location.
    if request.method == "POST" and request.form.get("trace_path") in ("1", "status"):
        from trace_radar_path import handle_path
        return handle_path(load_core_devices, load_core_credentials, load_password,
                           read_yaml, DEVICES_FILE, ROOT, no_cache, safe_write_audit)
    mac = ""
    searched = False
    error = ""
    rows = []
    l2_only_rows = []
    failed_rows = []
    checked = 0
    found = 0
    failed_count = 0
    normalized_mac = ""
    requested_client_ip = ""
    resolved_ip_mac = ""
    selected_site = ""

    try:
        cores = load_core_devices()
    except Exception as exc:
        cores = []
        error = str(exc)

    site_options = []
    seen_sites = set()
    for core in cores:
        site_key = str(core.get("site", "")).strip().upper()
        if site_key and site_key not in seen_sites:
            seen_sites.add(site_key)
            site_options.append(
                {
                    "site": site_key,
                    "site_label": str(core.get("site_label", site_key)),
                }
            )
    if site_options:
        selected_site = site_options[0]["site"]

    if request.method == "POST" and not error:
        started = time.monotonic()
        searched = True
        mac = request.form.get("mac", "").strip()
        selected_site = request.form.get("site", selected_site).strip().upper()

        try:
            # ACTIONS-89 v6: only strict dotted-decimal IPv4 uses ARP.
            # Cisco dotted MAC (aabb.ccdd.eeff), full MAC and suffix stay unchanged.
            from intel_ip_arp_actions89_v6 import is_ipv4_request, normalize_ipv4, resolve_client_mac
            if is_ipv4_request(mac):
                requested_client_ip = normalize_ipv4(mac)
            else:
                normalized_mac = normalize_mac(mac)
            if not cores:
                raise ValueError(
                    "Ядра пока не добавлены. Запусти: sudo /opt/portsec/bin/portsec-core-add"
                )

            query_cores = [
                core for core in cores
                if str(core.get("site", "")).strip().upper() == selected_site
            ]
            if not query_cores:
                raise ValueError("Выбранный объект не настроен в INTEL PENTIUM.")

            core_credentials = load_core_credentials()
            if requested_client_ip:
                # ARP resolution is read-only. Incomplete/ambiguous results raise
                # a user-visible error instead of choosing a random MAC.
                resolved_ip_mac = resolve_client_mac(query_cores, requested_client_ip, core_credentials)
                normalized_mac = resolved_ip_mac
            checked = len(query_cores)
            results = []

            with ThreadPoolExecutor(max_workers=min(3, checked)) as pool:
                futures = []
                for core in query_cores:
                    credential = core_credentials.get(str(core.get("site", "")).upper())
                    if not credential:
                        results.append(
                            {
                                "ok": False,
                                "switch": str(core.get("name", "—")),
                                "host": str(core.get("host", "—")),
                                "site": str(core.get("site", "")),
                                "site_label": str(core.get("site_label", "—")),
                                "vendor": str(core.get("vendor", "")),
                                "error": (
                                    "Для этого ядра не настроены login/password. "
                                    "Запусти sudo /opt/portsec/bin/portsec-core-add "
                                    "и полностью перезапиши площадку."
                                ),
                            }
                        )
                        continue
                    query_device = dict(core)
                    query_device["user"] = credential["user"]
                    futures.append(
                        pool.submit(
                            action92_query_core_cached,
                            query_core_device,
                            query_device,
                            resolved_ip_mac if requested_client_ip else mac,
                            credential["password"],
                            not bool(requested_client_ip),
                        )
                    )
                for future in as_completed(futures):
                    results.append(future.result())

            results.sort(
                key=lambda item: (
                    str(item.get("site", "")),
                    str(item.get("switch", "")),
                )
            )

            for result in results:
                if not result.get("ok"):
                    failed_rows.append(
                        {
                            "site_label": result.get("site_label", "—"),
                            "switch": result.get("switch", "—"),
                            "host": result.get("host", "—"),
                            "error": result.get("error", "Ошибка опроса."),
                        }
                    )
                    continue

                for match in result.get("matches") or []:
                    # Do not show unrelated IPs which share the resolved MAC.
                    if requested_client_ip and str(match.get("ip", "")).strip() != requested_client_ip:
                        continue
                    l2_entries = match.get("l2_entries") or []
                    l2_port = "—"
                    l2_vlan = "—"
                    if l2_entries:
                        ports = []
                        vlans = []
                        for entry in l2_entries:
                            port = str(entry.get("port", "—"))
                            vlan = str(entry.get("vlan", "—"))
                            if port not in ports:
                                ports.append(port)
                            if vlan not in vlans:
                                vlans.append(vlan)
                        l2_port = ", ".join(ports) or "—"
                        l2_vlan = ", ".join(vlans) or "—"

                    rows.append(
                        {
                            "site_label": result.get("site_label", "—"),
                            "switch": result.get("switch", "—"),
                            "host": result.get("host", "—"),
                            "ip": match.get("ip", "—"),
                            "mac": match.get("mac", "—"),
                            "interface": match.get("interface", "—"),
                            "vlan": match.get("vlan", "—") if match.get("vlan", "—") != "—" else l2_vlan,
                            "l2_port": l2_port,
                        }
                    )

                for entry in result.get("l2_only") or []:
                    l2_only_rows.append(
                        {
                            "site_label": result.get("site_label", "—"),
                            "switch": result.get("switch", "—"),
                            "mac": entry.get("mac", "—"),
                            "vlan": entry.get("vlan", "—"),
                            "port": entry.get("port", "—"),
                            "entry_type": entry.get("entry_type", "—"),
                        }
                    )

            # ACTIONS-76: INTEL PENTIUM actual switch and L2 port
            # Use the full MAC learned by the core lookup. This avoids a
            # suffix-only request (for example bee0) becoming ambiguous.
            endpoint_switch_details = {}
            if rows:
                try:
                    lookup_mac = str(rows[0].get("mac", "")).strip()
                    if not lookup_mac:
                        lookup_mac = normalized_mac
                    endpoint_switch_details = lookup_endpoint_switch_ips(
                        selected_site,
                        lookup_mac,
                    )
                except Exception:
                    endpoint_switch_details = {}

            # ACTIONS-89 v5: inventory names are matched to the exact IPs
            # already returned by the read-only endpoint search. No new SSH.
            try:
                site_inventory = read_yaml(DEVICES_FILE).get("cisco_sites") or {}
                configured_devices = site_inventory.get(selected_site) or []
                known_switch_names = {
                    str(device["host"]).strip(): str(device["name"]).strip()
                    for device in configured_devices
                    if isinstance(device, dict) and device.get("host") and device.get("name")
                }
            except Exception:
                # Name enrichment is optional; preserve successful MAC/IP search.
                known_switch_names = {}

            for row in rows:
                row_key = mac_key(row.get("mac", ""))
                details = endpoint_switch_details.get(row_key, {})
                switch_hosts = details.get("hosts", [])
                switch_ports = details.get("ports", [])
                names = [known_switch_names.get(str(host).strip(), "—") for host in switch_hosts]
                row["switch_name"] = " / ".join(names) if names else "—"

                row["switch_ip"] = (
                    ", ".join(switch_hosts)
                    if switch_hosts
                    else "\u2014"
                )
                # ACTIONS-87: preserve L2 port fallback
                # Endpoint/access lookup wins when it has a port.  If that
                # best-effort enrichment returns nothing, keep the L2 port
                # already learned by the core lookup instead of replacing it
                # with an em dash.
                previous_l2_port = str(row.get("l2_port", "")).strip()
                endpoint_l2_port = ", ".join(switch_ports).strip()
                if endpoint_l2_port:
                    row["endpoint_port"] = endpoint_l2_port
                    row["l2_port"] = endpoint_l2_port
                elif previous_l2_port and previous_l2_port not in ("-", "\u2014"):
                    row["l2_port"] = previous_l2_port
                else:
                    row["l2_port"] = "\u2014"

            found = len(rows)
            failed_count = len(failed_rows)

        except Exception as exc:
            error = str(exc)

        safe_write_audit(
            "core_lookup",
            "error" if error else "ok",
            mac=normalized_mac or mac,
            remote_addr=request.remote_addr or "",
            details={
                "configured": len(cores),
                "selected_site": selected_site,
                "checked": checked,
                "found": found,
                "failed": failed_count,
                "vendor_profiles": sorted(
                    set(str(core.get("vendor", "")) for core in cores)
                ),
                "read_only": True,
                "search_profile": "actions-37-cisco-one-button",
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "error": error,
            },
        )

    return render_template_string(
        CORE_PAGE,
        version=VERSION,
        cores=cores,
        configured=len(cores),
        site_options=site_options,
        selected_site=selected_site,
        mac=mac,
        requested_client_ip=requested_client_ip,
        resolved_ip_mac=resolved_ip_mac,
        searched=searched,
        error=error,
        rows=rows,
        l2_only_rows=l2_only_rows,
        failed_rows=failed_rows,
        checked=checked,
        found=found,
        failed_count=failed_count,
    )


@app.route(
    "/health",
    methods=["GET"],
)
def health():
    return (
        "OK {}\n".format(VERSION),
        200,
        {
            "Content-Type":
                "text/plain; charset=utf-8"
        },
    )


@app.route(
    "/audit",
    methods=["GET"],
)
def audit():
    return render_template_string(
        AUDIT_PAGE,
        events=read_audit(200),
        version=VERSION,
    )


@app.route(
    "/api/port-diagnostics",
    methods=["POST"],
)
def port_diagnostics():
    started = time.monotonic()
    remote_addr = request.remote_addr or ""
    target = {}

    try:
        body = request.get_json(
            silent=True,
        ) or {}
        token = body.get("token", "")

        if not token:
            raise ValueError(
                "Не передана ссылка диагностики."
            )

        target = load_diagnostic_token(token)
        password = load_password()
        result = query_port_diagnostics(
            target,
            password,
        )
        elapsed_ms = int(
            (time.monotonic() - started) * 1000
        )

        if result.get("ok", False):
            diagnostics = (
                result.get("diagnostics")
                or {}
            )
            safe_write_audit(
                "port_diagnostics",
                "ok",
                switch_name=target["switch"],
                port=target["port"],
                vendor=target["vendor"],
                remote_addr=remote_addr,
                details={
                    "elapsed_ms": elapsed_ms,
                    "protected": bool(
                        diagnostics.get(
                            "protected",
                            False,
                        )
                    ),
                    "mode": diagnostics.get(
                        "mode",
                        "unknown",
                    ),
                },
            )

            return jsonify(result), 200

        error = result.get(
            "error",
            "Диагностика не выполнена.",
        )
        safe_write_audit(
            "port_diagnostics",
            "error",
            switch_name=target["switch"],
            port=target["port"],
            vendor=target["vendor"],
            remote_addr=remote_addr,
            details={
                "elapsed_ms": elapsed_ms,
                "error": str(error),
            },
        )

        return jsonify(
            {
                "ok": False,
                "error": str(error),
            }
        ), 502

    except ValueError as error:
        safe_write_audit(
            "port_diagnostics",
            "rejected",
            switch_name=target.get(
                "switch",
                "",
            ),
            port=target.get("port", ""),
            vendor=target.get(
                "vendor",
                "",
            ),
            remote_addr=remote_addr,
            details={
                "error": str(error),
            },
        )

        return jsonify(
            {
                "ok": False,
                "error": str(error),
            }
        ), 400

    except Exception as error:
        safe_write_audit(
            "port_diagnostics",
            "error",
            switch_name=target.get(
                "switch",
                "",
            ),
            port=target.get("port", ""),
            vendor=target.get(
                "vendor",
                "",
            ),
            remote_addr=remote_addr,
            details={
                "error": str(error),
            },
        )

        return jsonify(
            {
                "ok": False,
                "error": str(error),
            }
        ), 500



@app.route(
    "/api/port-action-dry-run",
    methods=["POST"],
)
def port_action_dry_run():
    started = time.monotonic()
    remote_addr = request.remote_addr or ""
    target = {}

    action_labels = {
        "remove_blackhole": "Проверить снятие blackhole",
        "remove_sticky": "Проверить удаление sticky MAC",
        "remove_lockdown": "Тест: удалить lockdown MAC",
        "recover_blackhole": "Восстановить MAC и вернуть lockdown",
        "relearn_sticky": "Переобучить sticky на порту",
        "extreme_phase1": "PHASE 1",
        "extreme_phase2": "PHASE 2",
        "extreme_restart": "Перезапустить порт",
        "cisco_portsec": "PORT SECURITY",
        "huawei_phase1": "PHASE 1",
        "huawei_phase2": "PHASE 2",
    }

    try:
        body = request.get_json(silent=True) or {}
        token = body.get("token", "")
        action_id = str(body.get("action_id", "")).strip()

        if not token:
            raise ValueError("Не передана ссылка действия.")

        if action_id not in action_labels:
            raise ValueError("Неизвестное действие.")

        target = load_action_token(token)

        if action_id not in target["allowed_actions"]:
            raise ValueError(
                "Действие не разрешено для этой записи."
            )

        password = load_password()
        result = query_port_action_precheck(
            target,
            action_id,
            password,
        )
        elapsed_ms = int((time.monotonic() - started) * 1000)

        execution_token = make_action_execution_token(
            target,
            action_id,
        )

        safe_write_audit(
            "port_action_precheck",
            "ok",
            switch_name=target["switch"],
            port=target["port"],
            vendor=target["vendor"],
            remote_addr=remote_addr,
            details={
                "action_id": action_id,
                "mac": target["mac"],
                "vlan": target["vlan"],
                "entry_type": target["entry_type"],
                "elapsed_ms": elapsed_ms,
                "ready": True,
                "execution_allowed": bool(execution_token),
                "commands_changed": False,
                "stages": result.get("stages", {}),
                "before_snapshot": result.get("before_snapshot", {}),
            },
        )

        return jsonify(
            {
                "ok": True,
                "dry_run": True,
                "live_precheck": True,
                "ready": True,
                "status": result.get("status", "READY"),
                "action_id": action_id,
                "action_label": action_labels[action_id],
                "switch": target["switch"],
                "host": target["host"],
                "vendor": target["vendor"],
                "port": target["port"],
                "mac": target["mac"],
                "vlan": target["vlan"],
                "entry_type": target["entry_type"],
                "matched_entry": result.get("matched_entry"),
                "matched_config_line": result.get(
                    "matched_config_line"
                ),
                "vlan_name": result.get("vlan_name"),
                "planned_commands": result.get(
                    "planned_commands", []
                ),
                "warning": result.get("warning", ""),
                "sticky_before": result.get("sticky_before", []),
                "planned_clear_command": result.get(
                    "planned_clear_command"
                ),
                "bounce_required": bool(
                    result.get("bounce_required", False)
                ),
                "planned_bounce_commands": result.get(
                    "planned_bounce_commands", []
                ),
                "port_status": result.get("port_status", ""),
                "violation_mode": result.get("violation_mode", ""),
                "neighbor_lockdowns_before": result.get(
                    "neighbor_lockdowns_before", []
                ),
                "phase_vlans": result.get("phase_vlans", []),
                "phase_macs": result.get("phase_macs", []),
                "diagnostics": result.get("diagnostics"),
                "stages": result.get("stages", {}),
                "before_snapshot": result.get("before_snapshot", {}),
                "execution_token": execution_token,
                "message": result.get(
                    "message",
                    "Повторная SSH-проверка успешна. "
                    "Команды изменения не выполнялись.",
                ),
            }
        ), 200

    except ValueError as error:
        safe_write_audit(
            "port_action_precheck",
            "rejected",
            switch_name=target.get("switch", ""),
            port=target.get("port", ""),
            vendor=target.get("vendor", ""),
            remote_addr=remote_addr,
            details={
                "error": str(error),
                "commands_changed": False,
            },
        )
        return jsonify({"ok": False, "error": str(error)}), 400

    except RuntimeError as error:
        safe_write_audit(
            "port_action_precheck",
            "error",
            switch_name=target.get("switch", ""),
            port=target.get("port", ""),
            vendor=target.get("vendor", ""),
            remote_addr=remote_addr,
            details={
                "error": str(error),
                "commands_changed": False,
            },
        )
        return jsonify({"ok": False, "error": str(error)}), 502

    except Exception as error:
        safe_write_audit(
            "port_action_precheck",
            "error",
            switch_name=target.get("switch", ""),
            port=target.get("port", ""),
            vendor=target.get("vendor", ""),
            remote_addr=remote_addr,
            details={
                "error": str(error),
                "commands_changed": False,
            },
        )
        return jsonify(
            {
                "ok": False,
                "error": "{}: {}".format(
                    type(error).__name__,
                    error,
                ),
            }
        ), 500


@app.route(
    "/api/port-action-execute",
    methods=["POST"],
)
def port_action_execute():
    started = time.monotonic()
    remote_addr = request.remote_addr or ""
    target = {}
    action92_invalidate_all()

    try:
        body = request.get_json(silent=True) or {}
        execution_token = body.get("execution_token", "")

        if not execution_token:
            raise ValueError(
                "Не передано подтверждение действия."
            )

        target = load_action_execution_token(execution_token)
        claim_action_execution_token(execution_token)
        password = load_password()
        result = query_port_action_execute(target, password)
        acknowledge_cisco_violation(target, result)
        acknowledge_huawei_static_flap(target, result)
        elapsed_ms = int((time.monotonic() - started) * 1000)

        safe_write_audit(
            "port_action_execute",
            "warning" if result.get("verify_warning") else "ok",
            switch_name=target["switch"],
            port=target["port"],
            vendor=target["vendor"],
            remote_addr=remote_addr,
            details={
                "action_id": target["action_id"],
                "mac": target["mac"],
                "vlan": target["vlan"],
                "elapsed_ms": elapsed_ms,
                "changed": bool(result.get("changed", False)),
                "port_bounced": bool(
                    result.get("port_bounced", False)
                ),
                "sticky_cleared": bool(
                    result.get("sticky_cleared", False)
                ),
                "relearned_count": int(
                    result.get("relearned_count", 0) or 0
                ),
                "relocked": bool(result.get("relocked", False)),
                "verified_before_save": bool(
                    result.get("verified_before_save", False)
                ),
                "saved": bool(result.get("saved", False)),
                "phase1_completed": bool(result.get("phase1_completed", False)),
                "save_required": bool(
                    result.get("save_required", True)
                ),
                "postcheck_ok": bool(
                    result.get("postcheck_ok", False)
                ),
                "status": result.get("status", "COMPLETED"),
                "state_uncertain": bool(
                    result.get("state_uncertain", False)
                ),
                "verify_warning": result.get("verify_warning", ""),
                "stages": result.get("stages", {}),
                "before_snapshot": result.get("before_snapshot", {}),
                "after_snapshot": result.get("after_snapshot", {}),
            },
        )

        return jsonify(
            {
                "ok": True,
                "completed": True,
                "action_id": target["action_id"],
                "switch": target["switch"],
                "host": target["host"],
                "vendor": target["vendor"],
                "port": target["port"],
                "mac": target["mac"],
                "vlan": target["vlan"],
                "vlan_name": result.get("vlan_name"),
                "status": result.get("status", "COMPLETED"),
                "state_uncertain": bool(result.get("state_uncertain", False)),
                "stages": result.get("stages", {}),
                "verify_warning": result.get("verify_warning", ""),
                "before_snapshot": result.get("before_snapshot", {}),
                "after_snapshot": result.get("after_snapshot", {}),
                "port_bounced": bool(
                    result.get("port_bounced", False)
                ),
                "relocked": bool(result.get("relocked", False)),
                "saved": bool(result.get("saved", False)),
                "phase1_completed": bool(result.get("phase1_completed", False)),
                "save_required": bool(
                    result.get("save_required", True)
                ),
                "postcheck_ok": bool(
                    result.get("postcheck_ok", False)
                ),
                "final_port_status": result.get("final_port_status", ""),
                "sticky_cleared": bool(
                    result.get("sticky_cleared", False)
                ),
                "relearned_count": int(
                    result.get("relearned_count", 0) or 0
                ),
                "learned_macs": result.get("learned_macs", []),
                "removed_macs": result.get("removed_macs", []),
                "retained_macs": result.get("retained_macs", []),
                "message": result.get(
                    "message",
                    "Действие проверено, выполнено и сохранено.",
                ),
                "final_entries": result.get("final_entries", []),
                "phase_vlans": result.get("phase_vlans", []),
                "phase_macs": result.get("phase_macs", []),
            }
        ), 200

    except ValueError as error:
        safe_write_audit(
            "port_action_execute",
            "rejected",
            switch_name=target.get("switch", ""),
            port=target.get("port", ""),
            vendor=target.get("vendor", ""),
            remote_addr=remote_addr,
            details={
                "error": str(error),
                "changed": False,
            },
        )
        return jsonify({"ok": False, "error": str(error)}), 400

    except PortActionExecutionError as error:
        failed = error.result
        safe_write_audit(
            "port_action_execute",
            "unknown" if failed.get("state_uncertain", False) else "error",
            switch_name=target.get("switch", ""),
            port=target.get("port", ""),
            vendor=target.get("vendor", ""),
            remote_addr=remote_addr,
            details={
                "error": str(error),
                "status": failed.get("status", "ERROR"),
                "state_uncertain": bool(failed.get("state_uncertain", False)),
                "changed": bool(failed.get("changed", False)),
                "saved": bool(failed.get("saved", False)),
                "stages": failed.get("stages", {}),
                "before_snapshot": failed.get("before_snapshot", {}),
                "after_snapshot": failed.get("after_snapshot", {}),
                "rollback_result": failed.get("rollback_result", []),
            },
        )
        return jsonify(
            {
                "ok": False,
                "error": str(error),
                "status": failed.get("status", "ERROR"),
                "state_uncertain": bool(failed.get("state_uncertain", False)),
                "changed": bool(failed.get("changed", False)),
                "saved": bool(failed.get("saved", False)),
                "stages": failed.get("stages", {}),
                "verify_warning": failed.get("verify_warning", ""),
                "rollback_result": failed.get("rollback_result", []),
            }
        ), 502

    except RuntimeError as error:
        safe_write_audit(
            "port_action_execute",
            "error",
            switch_name=target.get("switch", ""),
            port=target.get("port", ""),
            vendor=target.get("vendor", ""),
            remote_addr=remote_addr,
            details={
                "error": str(error),
                "state_uncertain": True,
            },
        )
        return jsonify({"ok": False, "error": str(error)}), 502

    except Exception as error:
        safe_write_audit(
            "port_action_execute",
            "error",
            switch_name=target.get("switch", ""),
            port=target.get("port", ""),
            vendor=target.get("vendor", ""),
            remote_addr=remote_addr,
            details={
                "error": str(error),
                "state_uncertain": True,
            },
        )
        return jsonify(
            {
                "ok": False,
                "error": "{}: {}".format(
                    type(error).__name__,
                    error,
                ),
            }
        ), 500


@app.route(
    "/",
    methods=["GET", "POST"],
)
def index():
    site = "DM"
    mac = ""
    searched = False
    error = ""
    rows = []
    checked = 0
    found = 0
    transit = 0
    failed_count = 0
    failed_rows = []
    transit_rows = []
    violation_rows = []
    huawei_violation_rows = []
    trap_history_rows = []
    workers = 0
    normalized_mac = ""
    search_elapsed_ms = 0
    device_timings = []

    if request.method == "POST":
        started = time.monotonic()
        searched = True

        site = request.form.get(
            "site",
            "DM",
        ).upper()

        mac = request.form.get(
            "mac",
            "",
        ).strip()

        try:
            if site not in {
                "ZH",
                "DM",
                "NR",
                "AKS",
                "VLG",
                "CBZ",
                "GKC",
                "MZH",
            }:
                raise ValueError(
                    "Некорректная площадка."
                )

            normalized_mac = normalize_mac(mac)

            config = read_yaml(
                DEVICES_FILE
            )

            sites = (
                config.get("cisco_sites")
                or {}
            )

            devices = (
                sites.get(site)
                or []
            )

            if not devices:
                raise ValueError(
                    "Для площадки {} коммутаторы "
                    "пока не добавлены.".format(site)
                )

            for item in devices:
                for key in (
                    "name",
                    "host",
                    "user",
                ):
                    if not item.get(key):
                        raise RuntimeError(
                            "В cisco_devices.yml "
                            "отсутствует поле {}.".format(
                                key
                            )
                        )

            password = load_password()

            checked = len(devices)
            workers = search_worker_count(checked)

            results, cache_generation = action92_get_switch_results(
                site, normalized_mac, devices,
            )
            if results is None:
                password = load_password()
                results = []
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futures = [
                        pool.submit(query_device, item, normalized_mac, password)
                        for item in devices
                    ]
                    for future in as_completed(futures):
                        results.append(future.result())
                action92_put_switch_results(
                    site, normalized_mac, devices, results, cache_generation,
                )

            results.sort(
                key=lambda item: str(
                    item.get(
                        "switch",
                        "",
                    )
                )
            )

            rows, found, transit = build_rows(
                results
            )

            trap_history_rows = _actions99_rows(results)
            # ACTIONS-51: log violations stay in a separate section, but a
            # signed Cisco PORT SECURITY action token is issued for the exact
            # switch/physical port.  The live action adapter revalidates the
            # same PSECURE_VIOLATION before clearing sticky on that port.
            violation_rows = []
            for device in results:
                if (
                    not device.get("ok")
                    or str(device.get("vendor", "")).lower() != "cisco"
                ):
                    continue
                for record in device.get("violation_records") or []:
                    if cisco_violation_is_suppressed(device, record):
                        continue
                    violation_entry = {
                        "mac": record.get("mac", ""),
                        "vlan": "LOG",
                        "entry_type": "violation",
                        "port": record.get("port", ""),
                        "device_count": 0,
                        "is_transit": False,
                    }
                    action_token = make_action_token(
                        device,
                        violation_entry,
                        False,
                        False,
                    )
                    violation_rows.append({
                        "switch": device.get("switch", "—"),
                        "host": device.get("host", "—"),
                        "mac": record.get("mac", "—"),
                        "port": record.get("port", "—"),
                        "last_seen": record.get("last_seen", "—"),
                        "event_count": int(record.get("event_count", 0)),
                        "status": "PSECURE_VIOLATION / журнал Cisco",
                        "action_token": action_token,
                    })

            # ACTIONS-52: Huawei static-MAC flapping log events are shown
            # separately from live MAC/sticky rows, but use the existing
            # signed Huawei PORT SECURITY port-wide sticky-clear workflow.
            huawei_violation_rows = []
            for device in results:
                if (
                    not device.get("ok")
                    or str(device.get("vendor", "")).lower() != "huawei"
                ):
                    continue
                for record in device.get("static_flap_records") or []:
                    if huawei_static_flap_is_suppressed(device, record):
                        continue
                    violation_entry = {
                        "mac": record.get("mac", ""),
                        "vlan": str(record.get("vlan", "")),
                        "entry_type": "static-flap",
                        "port": record.get("port", ""),
                        "device_count": 0,
                        "is_transit": False,
                        "last_seen": record.get("last_seen", ""),
                        "event_count": int(record.get("event_count", 0) or 0),
                    }
                    action_token = make_action_token(
                        device,
                        violation_entry,
                        False,
                        False,
                    )
                    huawei_violation_rows.append({
                        "switch": device.get("switch", "—"),
                        "host": device.get("host", "—"),
                        "mac": record.get("mac", "—"),
                        "vlan": record.get("vlan", "—"),
                        "port": record.get("port", "—"),
                        "last_seen": record.get("last_seen", "—"),
                        "event_count": int(record.get("event_count", 0)),
                        "status": "PORTSECSTATICFLP / журнал Huawei",
                        "action_token": action_token,
                    })

            device_timings = sorted(
                [
                    {
                        "switch": str(item.get("switch", "")),
                        "vendor": str(item.get("vendor", "")),
                        "elapsed_ms": int(item.get("elapsed_ms", 0) or 0),
                        "command_count": int(item.get("command_count", 0) or 0),
                        "ok": bool(item.get("ok", False)),
                    }
                    for item in results
                ],
                key=lambda item: item["elapsed_ms"],
                reverse=True,
            )

            failed_rows = [
                row for row in rows
                if row.get("failed")
            ]
            transit_rows = [
                row for row in rows
                if (
                    not row.get("failed")
                    and row.get("is_transit")
                )
            ]
            rows = [
                row for row in rows
                if (
                    not row.get("failed")
                    and not row.get("is_transit")
                )
            ]
            failed_count = len(failed_rows)

        except Exception as exc:
            error = str(exc)

        search_elapsed_ms = int(
            (time.monotonic() - started) * 1000
        )

        safe_write_audit(
            "search",
            "error" if error else "ok",
            site=site,
            mac=normalized_mac or mac,
            remote_addr=request.remote_addr or "",
            details={
                "checked": checked,
                "found": found,
                "transit": transit,
                "failed": failed_count,
                "workers": workers,
                "search_profile": "actions-57-huawei-two-phase",
                "historical_violations": len(violation_rows),
                "huawei_static_flaps": len(huawei_violation_rows),
                "elapsed_ms": search_elapsed_ms,
                "vault_cache_ttl": _vault_cache_ttl(),
                "slowest_switches": device_timings[:5],
                "error": error,
            },
        )

    return render_template_string(
        PAGE,
        version=VERSION,
        site=site,
        mac=mac,
        searched=searched,
        error=error,
        rows=rows,
        checked=checked,
        found=found,
        transit=transit,
        failed_count=failed_count,
        failed_rows=failed_rows,
        transit_rows=transit_rows,
        violation_rows=violation_rows,
        huawei_violation_rows=huawei_violation_rows,
        trap_history_rows=trap_history_rows,
    )


# ACTIONS-60: isolated read-only SWITCH MAP routes.
from switch_map_feature import register_switch_map
register_switch_map(
    app=app,
    root=ROOT,
    devices_file=DEVICES_FILE,
    load_password=load_password,
    read_yaml=read_yaml,
    no_cache=no_cache,
)


# ACTIONS-91 v5: isolated presentation-only backgrounds
from action91_backgrounds import register_backgrounds
register_backgrounds(app)


# PORTSEC_ACTIONS99_VENDOR_TRAP_V3
from huawei_trap_actions99 import (
    decorate_vendor_buttons as _actions99_vendor_buttons,
    query_device_with_history as _actions99_query_device,
    trap_rows_from_results as _actions99_rows,
)
# Decorate after every original PAGE assignment/augmentation has run.
PAGE = _actions99_vendor_buttons(PAGE)
_actions99_original_query_device = query_device

def query_device(device, mac, password):
    return _actions99_query_device(_actions99_original_query_device,
                                   device, mac, password)



# PORTSEC_ACTIONS100_HUAWEI_SILENT_V1
from huawei_silent_actions100 import decorate_huawei_silent as _actions100_huawei_silent
PAGE = _actions100_huawei_silent(PAGE)


# ROOM5_CODE_TREE_RESTORE
try:
 from code_tree_room5 import register_code_tree
 register_code_tree(app)
except Exception as _e:
 print('[room5] register skipped:', _e)
# >>> PORTSHIELD_SCOUT_EMBED_V1 BEGIN
try:
    from portshield_scout_embed import (
        decorate_portshield_page as _ps_scout_decorate,
        install_portshield_scout as _ps_scout_install,
    )
    PAGE = _ps_scout_decorate(PAGE)
    _ps_scout_install(
        app=app,
        root=ROOT,
        devices_file=DEVICES_FILE,
        load_password=load_password,
        read_yaml=read_yaml,
        no_cache=globals().get("no_cache"),
        safe_write_audit=globals().get("safe_write_audit"),
        port_is_explicitly_protected=globals().get("port_is_explicitly_protected"),
        invalidate_cache=globals().get("action92_invalidate_all"),
    )
except Exception as _ps_scout_err:
    print("[ps-scout] skipped:", _ps_scout_err)
# <<< PORTSHIELD_SCOUT_EMBED_V1 END
if __name__ == "__main__":
    initialize_audit()

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False,
        threaded=True,
    )
