#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import time

import pexpect

from .engine import CliSession, CliSessionError, clean_lines
from .ssh_transport import password_ssh


PROMPT = (
    r"(?m)^\r*[^\r\n]*[>#][ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)
PAGER_RULES = [
    (r'(?i)press\s+<space>\s+to\s+continue(?:\s+or\s+<q>\s+to\s+quit)?', ' '),
    (r'(?i)--more--', ' '),
]
CLI_ERROR_PATTERN = re.compile(
    r'(?im)^\s*(?:error:|unknown command|invalid input|incomplete command|syntax error)'
)
SAVE_CONFIRM_PATTERN = re.compile(
    r'(?i)(?:do you want to save configuration[^\r\n]*\(y\s*(?:or|/)\s*n\)|'
    r'do you want to save configuration[^\r\n]*\(y/N\)|'
    r'overwrite it\?\s*\(y/N\))\s*$'
)
SAVE_SUCCESS_PATTERN = re.compile(
    r'(?i)(?:configuration saved[^\r\n]*successfully|saving configuration[^\r\n]*done!)'
)

# Preserved from the proven Extreme PHASE executor. Host-key enforcement and
# legacy ssh-rsa cleanup are intentionally separate migrations.
SSH_OPTIONS = [
    '-o', 'ConnectTimeout=8',
    '-o', 'HostKeyAlgorithms=+ssh-rsa',
    '-o', 'PreferredAuthentications=password,keyboard-interactive',
    '-o', 'PubkeyAuthentication=no',
    '-o', 'StrictHostKeyChecking=no',
    '-o', 'UserKnownHostsFile=/dev/null',
    '-o', 'LogLevel=ERROR',
]


class ExtremeSession(CliSession):
    def __init__(self, child):
        CliSession.__init__(
            self,
            child=child,
            vendor='extreme',
            prompt_pattern=PROMPT,
            privileged_prompt_pattern=None,
            pager_rules=PAGER_RULES,
            error_pattern=CLI_ERROR_PATTERN,
            max_pages=200,
            metadata={
                'transport': 'openssh-password',
                'host_key_policy': 'legacy-insecure',
                'pager': 'EXOS SPACE continuation',
                'save': 'interactive-confirmed',
            },
        )

    @classmethod
    def connect(cls, host, user, password):
        child = password_ssh(
            host=host,
            user=user,
            password=password,
            ssh_options=SSH_OPTIONS,
            prompt_pattern=PROMPT,
            connect_timeout=20,
            login_timeout=25,
            ssh_binary=os.environ.get('PORTSEC_SSH_BINARY', '/usr/bin/ssh'),
        )
        return cls(child)

    def save(self):
        if self._closed:
            raise CliSessionError('CLI session is already closed.')

        started = time.monotonic()
        command = 'save'
        transcript = []
        confirmed = False
        success_hint = False

        try:
            self.child.sendline(command)
            for _ in range(12):
                state = self.child.expect(
                    [
                        SAVE_CONFIRM_PATTERN,
                        SAVE_SUCCESS_PATTERN,
                        PROMPT,
                        r'(?i)permission denied',
                        pexpect.EOF,
                        pexpect.TIMEOUT,
                    ],
                    timeout=240,
                )
                transcript.append(str(self.child.before or ''))
                if state <= 2:
                    transcript.append(str(self.child.after or ''))
                combined = ''.join(transcript)

                diagnostic = combined.replace('\r', '')
                if CLI_ERROR_PATTERN.search(diagnostic):
                    raise CliSessionError(
                        'ExtremeXOS rejected save: {!r}'.format(combined[-1800:])
                    )

                if state == 0:
                    if confirmed:
                        raise CliSessionError(
                            'Extreme requested save confirmation more than once.'
                        )
                    self.child.sendline('y')
                    confirmed = True
                    continue

                if state == 1:
                    success_hint = True
                    continue

                if state == 2:
                    # Preserve the proven executor semantics: EXOS versions vary;
                    # some emit an explicit success line, while others return to
                    # prompt after a confirmation dialog.
                    if success_hint or confirmed or combined.strip():
                        lines = clean_lines(combined, command)
                        self._event(command, 'save', False, 'ok', started)
                        return lines
                    raise CliSessionError('Extreme returned empty prompt after save.')

                if state == 3:
                    raise CliSessionError('Permission denied during Extreme save.')
                if state == 4:
                    raise CliSessionError('SSH session closed during Extreme save.')
                raise CliSessionError(
                    'Extreme save timed out: {!r}'.format(combined[-1800:])
                )

            raise CliSessionError('Extreme save could not be completed unambiguously.')
        except Exception as error:
            self._event(command, 'save', False, 'error', started, error=error)
            raise

    def close(self):
        # Preserve the previous Extreme PHASE executor: force-close rather than
        # send an EXOS mode-sensitive exit command.
        if self._closed:
            return
        self._closed = True
        try:
            if self.child is not None and self.child.isalive():
                self.child.close(force=True)
        except Exception:
            pass
