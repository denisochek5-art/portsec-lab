# -*- coding: utf-8 -*-
"""Presentation-only suppression of Huawei phase action result rows.

Preserves original event handlers, confirmation prompts, API requests,
server-side audit and operational failures unchanged.
"""
import re

MARKER = 'portsec-actions100-huawei-silent-v1'
STYLE = '''<style id="portsec-actions100-huawei-silent-v1">
/* Only a clicked Huawei PHASE 1/2 diagnostic row is hidden. */
tr.diagnostics-row[data-actions100-huawei-silent="1"],
.diagnostics-row[data-actions100-huawei-silent="1"] {
  display: none !important;
}
</style>'''
SCRIPT = '''<script id="portsec-actions100-huawei-silent-script-v1">
(function () {
  'use strict';
  // Capture phase clicks before the existing PORTSEC async listener runs.
  // Do not cancel the event or touch fetch / confirmation / audit handling.
  document.addEventListener('click', function (event) {
    var node = event.target;
    while (node && node !== document && node.nodeType === 1) {
      if (node.tagName === 'BUTTON' && node.hasAttribute('data-action')) break;
      node = node.parentNode;
    }
    if (!node || node === document || node.tagName !== 'BUTTON') return;
    var action = node.getAttribute('data-action');
    if (action !== 'huawei_phase1' && action !== 'huawei_phase2') return;
    var targetId = node.getAttribute('data-target');
    var row = targetId && document.getElementById(targetId);
    if (!row || !row.classList || !row.classList.contains('diagnostics-row')) return;
    row.setAttribute('data-actions100-huawei-silent', '1');
    // The original callback may unhide this row or write a red error.
    // The scoped !important rule keeps it invisible without mutating data.
  }, true);
}());
</script>'''


def decorate_huawei_silent(page):
    if not isinstance(page, str):
        raise ValueError('ACTIONS-100: PAGE must be text')
    if MARKER in page:
        raise ValueError('ACTIONS-100: already installed')
    if len(re.findall(r'</head\s*>', page, re.I)) != 1 or len(re.findall(r'</body\s*>', page, re.I)) != 1:
        raise ValueError('ACTIONS-100: unknown HTML structure')
    for token in ('data-action="huawei_phase1"',
                  'diagnostics-row', 'diagnostics-panel', 'data-target'):
        if token not in page:
            raise ValueError('ACTIONS-100: missing UI component: ' + token)
    out = re.sub(r'</head\s*>', lambda m: STYLE + '\n' + m.group(0), page, count=1, flags=re.I)
    out = re.sub(r'</body\s*>', lambda m: SCRIPT + '\n' + m.group(0), out, count=1, flags=re.I)
    if out.count('id="portsec-actions100-huawei-silent-v1"') != 1 or out.count('id="portsec-actions100-huawei-silent-script-v1"') != 1:
        raise ValueError('ACTIONS-100: injection marker failure')
    return out
