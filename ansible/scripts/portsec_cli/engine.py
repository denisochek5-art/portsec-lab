#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
import time

import pexpect


class CliSessionError(RuntimeError):
    pass


class CliCommandError(CliSessionError):
    pass


def clean_lines(text, command):
    text = (text or '').replace('\r', '').replace('\x08', '')
    lines = [line.rstrip() for line in text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].strip() == command:
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


class CliSession(object):
    """Generic interactive CLI session around an authenticated pexpect child."""

    def __init__(
        self,
        child,
        vendor,
        prompt_pattern,
        privileged_prompt_pattern=None,
        pager_rules=None,
        error_pattern=None,
        max_pages=200,
        metadata=None,
    ):
        self.child = child
        self.vendor = str(vendor)
        self.prompt_pattern = prompt_pattern
        self.privileged_prompt_pattern = privileged_prompt_pattern
        self.pager_rules = list(pager_rules or [])
        self.error_pattern = error_pattern
        self.max_pages = int(max_pages)
        self.metadata = dict(metadata or {})
        self._events = []
        self._closed = False

    @staticmethod
    def classify_command(command):
        text = str(command).strip().lower()
        if text.startswith(('show ', 'display ')):
            return 'read'
        if text in ('terminal length 0', 'screen-length 0 temporary'):
            return 'control'
        if text in ('write memory', 'save', 'save configuration'):
            return 'save'
        return 'change'

    def _event(self, command, category, sensitive, status, started, pages=0, error=None):
        safe_command = '<REDACTED SENSITIVE COMMAND>' if sensitive else str(command)
        item = {
            'command': safe_command,
            'category': str(category),
            'sensitive': bool(sensitive),
            'status': str(status),
            'elapsed_ms': int(round((time.monotonic() - started) * 1000.0)),
            'pages': int(pages),
        }
        if error:
            item['error'] = (
                'Sensitive command failed; details redacted.'
                if sensitive else str(error)[-600:]
            )
        self._events.append(item)

    def run(self, command, timeout=30, sensitive=False, category=None):
        if self._closed:
            raise CliSessionError('CLI session is already closed.')

        command = str(command)
        category = category or self.classify_command(command)
        started = time.monotonic()
        pages = 0
        chunks = []
        prompt = ''

        try:
            self.child.sendline(command)

            expect_patterns = [self.prompt_pattern]
            for pattern, _response in self.pager_rules:
                expect_patterns.append(pattern)
            special_index = len(expect_patterns)
            expect_patterns.extend([
                r'(?i)permission denied',
                pexpect.EOF,
                pexpect.TIMEOUT,
            ])

            while True:
                state = self.child.expect(expect_patterns, timeout=timeout)
                chunks.append(self.child.before or '')

                if state == 0:
                    prompt = str(self.child.after or '')
                    break

                pager_index = state - 1
                if 0 <= pager_index < len(self.pager_rules):
                    pages += 1
                    if pages > self.max_pages:
                        raise CliCommandError(
                            'CLI pager exceeded safe page limit for {!r}.'.format(
                                '<REDACTED>' if sensitive else command
                            )
                        )
                    _pattern, response = self.pager_rules[pager_index]
                    self.child.send(response)
                    continue

                tail = ''.join(chunks)[-1800:]
                if sensitive:
                    tail = '<REDACTED>'
                raise CliSessionError(
                    'Command {!r} did not return device prompt; state {}; output: {!r}'.format(
                        '<REDACTED>' if sensitive else command,
                        state - special_index,
                        tail,
                    )
                )

            if self.privileged_prompt_pattern:
                if not re.search(self.privileged_prompt_pattern, prompt):
                    raise CliSessionError(
                        'Privileged CLI prompt was lost after command {!r}.'.format(
                            '<REDACTED>' if sensitive else command
                        )
                    )

            raw = ''.join(chunks)
            lines = clean_lines(raw, command)
            diagnostic = '\n'.join(lines)

            if self.error_pattern and self.error_pattern.search(diagnostic):
                detail = '<REDACTED>' if sensitive else diagnostic[-1400:]
                raise CliCommandError(
                    'Device rejected command {!r}: {!r}'.format(
                        '<REDACTED>' if sensitive else command,
                        detail,
                    )
                )

            self._event(command, category, sensitive, 'ok', started, pages=pages)
            return lines

        except Exception as error:
            self._event(
                command,
                category,
                sensitive,
                'error',
                started,
                pages=pages,
                error=error,
            )
            raise

    def safe_summary(self):
        return {
            'engine': 'portsec_cli_v1',
            'vendor': self.vendor,
            'metadata': dict(self.metadata),
            'events': [dict(item) for item in self._events],
        }

    def close(self, exit_command='exit', timeout=5):
        if self._closed:
            return
        self._closed = True
        child = self.child
        if child is None:
            return
        try:
            if child.isalive():
                child.sendline(exit_command)
                child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=timeout)
        except Exception:
            try:
                child.close(force=True)
            except Exception:
                pass
