#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from .engine import CliCommandError


STAGE_ORDER = ('PRECHECK', 'CHANGE', 'SAVE', 'VERIFY')
VALID_STATUSES = {
    'PENDING', 'RUNNING', 'OK', 'WARNING', 'ERROR', 'UNKNOWN',
    'SKIPPED', 'NOT_REQUIRED',
}


def make_stages(save_required=True):
    stages = {}
    for name in STAGE_ORDER:
        stages[name] = {
            'status': 'PENDING',
            'note': '',
        }
    if not save_required:
        stages['SAVE'] = {
            'status': 'NOT_REQUIRED',
            'note': 'Сохранение конфигурации для этого действия не выполняется.',
        }
    return stages


def set_stage(stages, name, status, note=''):
    name = str(name).upper()
    status = str(status).upper()
    if name not in STAGE_ORDER:
        raise ValueError('Unknown action stage: {!r}'.format(name))
    if status not in VALID_STATUSES:
        raise ValueError('Unknown action stage status: {!r}'.format(status))
    stages[name] = {
        'status': status,
        'note': str(note or ''),
    }


def stage_status(stages, name):
    return str((stages.get(str(name).upper()) or {}).get('status', 'PENDING'))


def active_stage(stages):
    for name in STAGE_ORDER:
        if stage_status(stages, name) == 'RUNNING':
            return name
    return ''


def finish_precheck_only(stages):
    for name in ('CHANGE', 'SAVE', 'VERIFY'):
        if stage_status(stages, name) == 'PENDING':
            set_stage(stages, name, 'SKIPPED', 'Precheck-only: этап не выполнялся.')


def mark_failure(stages, error):
    """Mark the currently RUNNING stage after an exception.

    A device-side CLI rejection is deterministic ERROR. A transport/prompt
    failure while CHANGE or SAVE is RUNNING is UNKNOWN because the command may
    already have been accepted by the switch before the session was lost.
    """
    name = active_stage(stages) or 'PRECHECK'
    deterministic = isinstance(error, CliCommandError)
    uncertain = name in ('CHANGE', 'SAVE') and not deterministic
    status = 'UNKNOWN' if uncertain else 'ERROR'
    set_stage(stages, name, status, '{}: {}'.format(type(error).__name__, error))
    return name, uncertain


def snapshot_lines(lines, max_lines=220, max_chars=24000):
    """Bound audit snapshots so one device cannot inflate SQLite indefinitely."""
    result = []
    chars = 0
    for raw in list(lines or [])[:max_lines]:
        line = str(raw)
        remaining = max_chars - chars
        if remaining <= 0:
            break
        if len(line) > remaining:
            line = line[:remaining] + '…'
        result.append(line)
        chars += len(line) + 1
        if chars >= max_chars:
            break
    if len(list(lines or [])) > len(result):
        result.append('<TRUNCATED>')
    return result


def compact_snapshot(value, max_items=80):
    if isinstance(value, list):
        return [dict(item) if isinstance(item, dict) else item for item in value[:max_items]]
    if isinstance(value, dict):
        return dict(value)
    return value
