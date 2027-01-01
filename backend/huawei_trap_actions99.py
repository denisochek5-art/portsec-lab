#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ACTIONS-99: read-only, best-effort Huawei trap history fallback.

Never emits action tokens or changes switch configuration.  No password is stored.
The live Huawei adapter and port-action workflows remain untouched.
"""
import portsec_device_profiles as device_profiles
import re
import subprocess
import sys
import time

MAC_TOKEN = re.compile(
    r'(?<![0-9a-fA-F])(?:[0-9a-fA-F]{4}[-.]){2}[0-9a-fA-F]{4}(?![0-9a-fA-F])'
    r'|(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}(?![0-9a-fA-F])'
    r'|(?<![0-9a-fA-F])[0-9a-fA-F]{12}(?![0-9a-fA-F])'
)
OLD_PORT = re.compile(
    r'(?i)\b(?:original[- ]?port|formerifdescname|former[- ]?port|old[- ]?port)\s*[:=]\s*([\w.:/\-]+)'
)
NEW_PORT = re.compile(
    r'(?i)\b(?:flapping[ -]?port(?:\s*\d+)?|move[- ]?ports?|currentifdescname|new[- ]?port)\s*[:=]\s*([\w.:/\-]+)'
)
BETWEEN = re.compile(
    r'(?i)\bbetween\s+port\s+([\w.:/\-]+)\s+and\s+port\s+([\w.:/\-]+)'
)
VLAN = re.compile(r'(?i)\b(?:vlanid|vlan-id|vlan)\s*[:=]\s*(\d{1,4})')
VLAN_IN = re.compile(r'(?i)\bin\s+vlan\s+(\d{1,4})\b')
EVENT = re.compile(r'(?i)\b(?:mac|flapp?ing|portsecstaticflp|macadd)\b')
TIME = re.compile(
    r'(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}(?:\s+\d{4})?\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\d\s+\d\d:\d\d:\d\d)',
    re.I,
)

# Keep label changes restricted to button content only.  Do not alter
# data-action, JS listeners, confirmation, backend operations or headings.
BUTTON_LABELS = {
    'extreme_phase1': 'outlook end',
    'extreme_phase2': 'Закрепить',
    'cisco_portsec': 'outlook end',
    'huawei_phase1': 'outlook end',
    'huawei_phase2': 'Сохранить',
}

STYLE = r'''<style id="portsec-actions99-vendor-buttons">
/* ACTIONS-99: action buttons only; all other controls untouched. */
html body.portsec-cyber button[data-action="extreme_phase1"],
html body.portsec-cyber button[data-action="extreme_phase2"] {
  background:linear-gradient(120deg,#44216c,#973fe0)!important;
  border:1px solid #ba77ff!important;color:#fff!important;
  box-shadow:0 0 13px rgba(148,58,223,.24)!important;
  text-shadow:none!important;
}
html body.portsec-cyber button[data-action="cisco_portsec"] {
  background:linear-gradient(125deg,#060810,#222b39)!important;
  border:1px solid #77869b!important;color:#f5f7ff!important;
  box-shadow:0 0 11px rgba(18,23,36,.34)!important;
  text-shadow:none!important;
}
html body.portsec-cyber button[data-action="huawei_phase1"],
html body.portsec-cyber button[data-action="huawei_phase2"] {
  background:linear-gradient(120deg,#601025,#b71b46)!important;
  border:1px solid #ee6b86!important;color:#fff!important;
  box-shadow:0 0 12px rgba(188,31,69,.24)!important;
  text-shadow:none!important;
}
html body.portsec-cyber button[data-action="extreme_phase1"]:disabled,
html body.portsec-cyber button[data-action="extreme_phase2"]:disabled,
html body.portsec-cyber button[data-action="cisco_portsec"]:disabled,
html body.portsec-cyber button[data-action="huawei_phase1"]:disabled,
html body.portsec-cyber button[data-action="huawei_phase2"]:disabled {
  opacity:.43!important;cursor:not-allowed!important;
}
html body button[data-action^="huawei_phase"]:focus-visible,
html body button[data-action^="extreme_phase"]:focus-visible,
html body.portsec-cyber button[data-action="cisco_portsec"]:focus-visible {
  outline:3px solid #fff!important;outline-offset:3px!important;
}
</style>'''

HISTORY_PANEL = r'''
{% if trap_history_rows %}
<section class="actions99-trap-history" aria-label="Исторические события Trap Buffer">
  <div class="summary">История MAC · Trap Buffer ({{ trap_history_rows|length }})</div>
  <div class="table-wrap"><table>
    <thead><tr><th>Коммутатор</th><th>IP</th><th>MAC</th><th>VLAN</th><th>Прежний порт</th><th>Следующий порт</th><th>Время события</th><th>Источник</th></tr></thead>
    <tbody>
    {% for t in trap_history_rows %}
    <tr><td>{{ t.switch }}</td><td>{{ t.host }}</td><td>{{ t.mac }}</td>
        <td>{{ t.vlan }}</td><td>{{ t.old_port }}</td><td>{{ t.new_port }}</td>
        <td>{{ t.last_seen }}</td><td>История; без действий</td></tr>
    {% endfor %}
    </tbody>
  </table></div>
</section>
{% endif %}
'''


def normalize_mac(value):
    return re.sub(r'[^0-9a-f]', '', str(value).lower())


def mac_matches(found, wanted):
    candidate = normalize_mac(found)
    wanted = normalize_mac(wanted)
    if len(candidate) != 12 or len(wanted) not in (4, 12):
        return False
    return candidate == wanted if len(wanted) == 12 else candidate.endswith(wanted)


def parse_trapbuffer(raw, requested_mac, max_records=60):
    """Extract evidence from Huawei trap messages; no inferred/current port state.

    Handles wrapped alarms by grouping continuation lines.  MAC matching is exact
    or suffix-only (last four hex digits). Only literal event text is parsed.
    """
    raw = str(raw or '')[:1500000].replace('\r', '')
    groups = []
    current = ''
    # Traps usually start with a month/date; prevent unrelated continuation
    # lines from being carried into a following event.
    new_event = re.compile(r'^(?:[A-Z][a-z]{2}\s+\d|\d{4}-\d\d-\d\d|%%\d{2}|\w+[/][0-9]+[/])')
    for ln in raw.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith('<') or ln.startswith('['):
            continue
        if new_event.search(ln) and current:
            groups.append(current)
            current = ln
        elif current:
            current += ' ' + ln
        else:
            current = ln
    if current:
        groups.append(current)
    result = []
    seen = set()
    for event in groups:
        if not EVENT.search(event):
            continue
        token = next((m.group(0) for m in MAC_TOKEN.finditer(event)
                      if mac_matches(m.group(0), requested_mac)), None)
        if token is None:
            continue
        old = OLD_PORT.search(event)
        new = NEW_PORT.search(event)
        between = BETWEEN.search(event)
        vlan = VLAN.search(event) or VLAN_IN.search(event)
        moment = TIME.search(event)
        mac = normalize_mac(token)
        row = {
            'mac': '{}-{}-{}'.format(mac[:4], mac[4:8], mac[8:]),
            'vlan': vlan.group(1) if vlan else '—',
            'old_port': (old.group(1).rstrip('.,;') if old else
                         between.group(1).rstrip('.,;') if between else '—'),
            'new_port': (new.group(1).rstrip('.,;') if new else
                         between.group(2).rstrip('.,;') if between else '—'),
            'last_seen': moment.group(0) if moment else '—',
        }
        key = tuple(row.values())
        if key in seen:
            continue
        seen.add(key)
        result.append(row)
        if len(result) >= max_records:
            break
    return result


BUTTONS_SCRIPT = r'''<script id="portsec-actions99-v3-button-labels">
(function () {
  'use strict';
  var names = {
    extreme_phase1:'outlook end', extreme_phase2:'Закрепить',
    cisco_portsec:'outlook end', huawei_phase1:'outlook end',
    huawei_phase2:'Сохранить'
  };
  function apply() {
    Object.keys(names).forEach(function (key) {
      var list = document.querySelectorAll('button[data-action="' + key + '"]');
      Array.prototype.forEach.call(list, function (btn) {
        if (btn.textContent.trim() === names[key]) return;
        // Retain SVG icons, spinners and nested action controls.
        if (!btn.children.length) { btn.textContent = names[key]; return; }
        var label = btn.querySelector('.btn-label, .action-label, [data-button-label]');
        if (label) { label.textContent = names[key]; return; }
        var textNodes = Array.prototype.filter.call(btn.childNodes,
          function (n) { return n.nodeType === 3 && n.nodeValue.trim(); });
        if (textNodes.length === 1) { textNodes[0].nodeValue = ' ' + names[key] + ' '; }
      });
    });
  }
  var scheduled = false;
  function schedule() {
    if (scheduled) return;
    scheduled = true;
    window.requestAnimationFrame(function () { scheduled = false; apply(); });
  }
  function start() {
    apply();
    if (window.MutationObserver) {
      new MutationObserver(schedule).observe(document.body, {childList:true, subtree:true});
    }
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded',start);
  } else {start();}
}());
</script>'''


def decorate_vendor_buttons(page):
    """Decorate the *computed* PAGE (including concatenated/augmented templates).

    Preserve every original button and its data-action/handlers. The DOM labels
    cover buttons created dynamically after the initial HTML parse.
    """
    if not isinstance(page, str):
        raise ValueError('PORTSEC PAGE is not a string')
    if 'portsec-actions99-vendor-buttons' in page:
        raise ValueError('ACTIONS-99 already installed')
    if page.lower().count('</head>') != 1 or page.lower().count('</body>') != 1:
        raise ValueError('Unexpected HTML page structure')
    if 'data-action' not in page:
        raise ValueError('No action controls in PORTSEC PAGE')
    # Replace static literal labels where they exist; dynamically created
    # buttons are handled by the small MutationObserver script below.
    for action, label in BUTTON_LABELS.items():
        pattern = re.compile(r'(<button\b(?=[^>]*\bdata-action\s*=\s*[\'\"]' +
                             re.escape(action) + r'[\'\"])[^>]*>)([^<]*)(</button>)',
                             re.I | re.S)
        page = pattern.sub(lambda m: m.group(1) + label + m.group(3), page)
    # Don't depend on the presence of exact string literals inside PAGE:
    # they may be assembled from runtime fragments or rendered by JavaScript.
    page = re.sub(r'</head>', lambda m: STYLE + '\n' + m.group(0), page, count=1, flags=re.I)
    page = re.sub(r'</body>', lambda m: HISTORY_PANEL + '\n' + BUTTONS_SCRIPT + '\n' + m.group(0),
                  page, count=1, flags=re.I)
    return page


def _ssh_read_trapbuffer(device, password):
    """One temporary read-only SSH connection.  Known SSH host keys are verified; new hosts follow TOFU.

    A missing/untrusted key causes a no-result fallback, NEVER a silent downgrade.
    """
    import pexpect
    host = str(device['host'])
    user = str(device['user'])
    if not re.fullmatch(r'[A-Za-z0-9_.:@-]{1,128}', host):
        raise ValueError('Invalid host')
    if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,128}', user):
        raise ValueError('Invalid user')
    args = [
        '-tt', '-o', 'ConnectTimeout=4',
        '-o', 'PreferredAuthentications=password,keyboard-interactive',
        '-o', 'PubkeyAuthentication=no',
        '-o', 'GSSAPIAuthentication=no',
        '-o', 'NumberOfPasswordPrompts=1',
        '-o', 'StrictHostKeyChecking=ask',
        '-o', 'LogLevel=ERROR',
        '{}@{}'.format(user, host),
    ]
    prompt = r'(?m)^[ \t]*(?:<[^<>\r\n]{1,128}>|\[[^\]\r\n]{1,128}\])[ \t]*\r?$'
    password_pattern = r'(?i)password\s*:\s*'
    user,password,pin=device_profiles.shield_credentials(device,password)
    args[-1]='{}@{}'.format(user,host)
    if pin:
        from pathlib import Path
        import sys
        scripts=str(Path(__file__).resolve().parent.parent/'ansible/scripts')
        if scripts not in sys.path:sys.path.insert(0,scripts)
        from portsec_profile_pin import options
        args=options(args,host,pin)
    child = pexpect.spawn('/usr/bin/ssh', args, encoding='utf-8',
                          codec_errors='replace', timeout=16)
    child.delaybeforesend = 0.05
    try:
        stage = child.expect([password_pattern,
                              r'(?i)are you sure you want to continue connecting\s*\([^)]+\)\?\s*',
                              r'(?i)permission denied',
                              pexpect.TIMEOUT, pexpect.EOF], timeout=10)
        if stage == 1 and not pin:
            # The legacy OpenSSH equivalent of accept-new (TOFU): new host
            # keys are remembered, while changed/mismatched host keys fail.
            child.sendline('yes')
            stage = child.expect([password_pattern, r'(?i)permission denied',
                                  pexpect.TIMEOUT, pexpect.EOF], timeout=10)
        if stage != 0:
            raise RuntimeError('SSH authentication unavailable')
        child.sendline(password)
        stage = child.expect([prompt, password_pattern,
                              r'(?i)permission denied', pexpect.TIMEOUT,
                              pexpect.EOF], timeout=12)
        if stage != 0:
            raise RuntimeError('Huawei CLI prompt unavailable')
        child.delaybeforesend = 0
        child.sendline('screen-length 0 temporary')
        stage = child.expect([prompt, pexpect.TIMEOUT, pexpect.EOF], timeout=5)
        if stage != 0:
            raise RuntimeError('Huawei paging setup timeout')
        child.sendline('display trapbuffer')
        stage = child.expect([prompt, pexpect.TIMEOUT, pexpect.EOF], timeout=22)
        if stage != 0:
            raise RuntimeError('Huawei Trap Buffer timeout')
        return child.before or ''
    finally:
        if child.isalive():
            child.close(force=True)


def query_device_with_history(original, device, mac, password):
    """Read-only fallback; original lookup result never changes on failure."""
    result = original(device, mac, password)
    if not isinstance(result, dict) or not result.get('ok'):
        return result
    vendor = str(result.get('vendor') or device.get('vendor') or '').lower()
    if vendor != 'huawei':
        return result
    # Only on a Huawei miss. Existing fast search stays exactly as before.
    if result.get('mac_entries') or result.get('static_flap_records'):
        return result
    try:
        raw = _ssh_read_trapbuffer(device, password)
        records = parse_trapbuffer(raw, mac)
        if records:
            result['trap_history_records'] = records
    except (Exception,) as exc:
        # Keep original result semantics. No password, SSH output, secrets or
        # remote CLI transcript is written to result/stderr/audit.
        result['trap_history_unavailable'] = type(exc).__name__
    return result


def trap_rows_from_results(results):
    rows = []
    for device in results:
        if str(device.get('vendor', '')).lower() != 'huawei':
            continue
        for r in device.get('trap_history_records') or []:
            item = dict(r)
            item['switch'] = str(device.get('switch') or '—')
            item['host'] = str(device.get('host') or '—')
            rows.append(item)
    return rows[:200]
