#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import time

import pexpect

from .engine import CliSession, CliSessionError, clean_lines
from .ssh_transport import password_ssh


PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"(?:<[^>\r\n]+>|\[[^\]\r\n]+\])"
    r"[ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)
USER_PROMPT = (
    r"(?m)^\r*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"<[^>\r\n]+>"
    r"[ \t]*"
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])*"
    r"[ \t]*\r*$"
)
PAGER_RULES = [
    (r'(?i)-{2,}[ \t]*more[ \t]*-{2,}', ' '),
]
CLI_ERROR_PATTERN = re.compile(
    r'(?im)^\s*(?:error:|unrecognized command|wrong parameter|'
    r'incomplete command|too many parameters)'
)
SAVE_CONFIRM_PATTERN = re.compile(
    r'(?i)(?:continue\?\s*(?:\(y/n\)|\[y/n\])|'
    r'are you sure[^\r\n]*\[y/n\])\s*:?\s*$'
)
SAVE_FILENAME_PATTERN = re.compile(r'(?i)please input the file name')
SAVE_SUCCESS_PATTERN = re.compile(
    r'(?i)(?:configuration file had been saved successfully|'
    r'save the configuration successfully|'
    r'configuration file[^\r\n]*saved successfully)'
)

# Preserved from the proven Huawei executor. Host-key hardening and legacy
# crypto cleanup are intentionally separate migrations.
SSH_OPTIONS = [
    '-o', 'ConnectTimeout=8',
    '-o', 'KexAlgorithms=+diffie-hellman-group14-sha1',
    '-o', 'HostKeyAlgorithms=+ssh-rsa',
    '-o', 'PreferredAuthentications=password,keyboard-interactive',
    '-o', 'PubkeyAuthentication=no',
    '-o', 'StrictHostKeyChecking=no',
    '-o', 'UserKnownHostsFile=/dev/null',
    '-o', 'LogLevel=ERROR',
]


class HuaweiSession(CliSession):
    def __init__(self, child):
        CliSession.__init__(
            self,
            child=child,
            vendor='huawei',
            prompt_pattern=PROMPT,
            privileged_prompt_pattern=None,
            pager_rules=PAGER_RULES,
            error_pattern=CLI_ERROR_PATTERN,
            max_pages=200,
            metadata={
                'transport': 'openssh-password',
                'host_key_policy': 'legacy-insecure',
                'pager': '---- More ---- -> SPACE',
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
            prompt_pattern=USER_PROMPT,
            connect_timeout=20,
            login_timeout=25,
            ssh_binary=os.environ.get('PORTSEC_SSH_BINARY', '/usr/bin/ssh'),
        )
        return cls(child)

    @staticmethod
    def classify_command(command):
        text = str(command).strip().lower()
        if text in ('system-view', 'return', 'quit'):
            return 'control'
        return CliSession.classify_command(command)

    def to_user_view(self):
        if self._closed:
            raise CliSessionError('CLI session is already closed.')

        started = time.monotonic()
        transcript = ''
        try:
            self.child.sendcontrol('z')
            state = self.child.expect(
                [USER_PROMPT, r'(?i)permission denied', pexpect.EOF, pexpect.TIMEOUT],
                timeout=10,
            )
            transcript += str(self.child.before or '')
            if state == 0:
                lines = clean_lines(transcript, 'Ctrl+Z')
                self._event('Ctrl+Z', 'control', False, 'ok', started)
                return lines
            if state == 1:
                raise CliSessionError('Permission denied after Ctrl+Z.')
            if state == 2:
                raise CliSessionError('SSH session closed after Ctrl+Z.')

            # Preserve the old executor fallback: send an empty line once and
            # verify user-view again before failing.
            self.child.sendline('')
            state = self.child.expect(
                [USER_PROMPT, r'(?i)permission denied', pexpect.EOF, pexpect.TIMEOUT],
                timeout=8,
            )
            transcript += str(self.child.before or '')
            if state == 0:
                lines = clean_lines(transcript, '')
                self._event('Ctrl+Z', 'control', False, 'ok', started)
                return lines
            if state == 1:
                raise CliSessionError(
                    'Permission denied while verifying user-view after Ctrl+Z.'
                )
            if state == 2:
                raise CliSessionError(
                    'SSH session closed while verifying user-view after Ctrl+Z.'
                )
            raise CliSessionError('Huawei user-view <...> not confirmed after Ctrl+Z.')
        except Exception as error:
            self._event('Ctrl+Z', 'control', False, 'error', started, error=error)
            raise

    def save(self):
        if self._closed:
            raise CliSessionError('CLI session is already closed.')

        started = time.monotonic()
        transcript = []
        confirmed = False
        saved = False

        try:
            self.child.sendline('save')
            for _ in range(10):
                state = self.child.expect(
                    [
                        SAVE_CONFIRM_PATTERN,
                        SAVE_FILENAME_PATTERN,
                        SAVE_SUCCESS_PATTERN,
                        USER_PROMPT,
                        r'(?i)permission denied',
                        pexpect.EOF,
                        pexpect.TIMEOUT,
                    ],
                    timeout=180,
                )
                transcript.append(str(self.child.before or ''))
                if state <= 3:
                    transcript.append(str(self.child.after or ''))
                combined = ''.join(transcript)

                if state == 0:
                    if confirmed:
                        raise CliSessionError(
                            'Huawei requested save confirmation more than once.'
                        )
                    self.child.sendline('y')
                    confirmed = True
                    continue

                if state == 1:
                    raise CliSessionError(
                        'Huawei save requested a file name; automatic name selection is forbidden.'
                    )

                if state == 2:
                    saved = True
                    continue

                if state == 3:
                    if saved or SAVE_SUCCESS_PATTERN.search(combined):
                        lines = clean_lines(combined, 'save')
                        self._event('save', 'save', False, 'ok', started)
                        return lines
                    raise CliSessionError(
                        'Huawei returned user-view without confirmed successful save: {!r}'.format(
                            combined[-1600:]
                        )
                    )

                if state == 4:
                    raise CliSessionError('Permission denied during Huawei save.')
                if state == 5:
                    raise CliSessionError('SSH session closed during Huawei save.')
                raise CliSessionError(
                    'Huawei save timed out: {!r}'.format(combined[-1600:])
                )

            raise CliSessionError('Huawei save could not be completed unambiguously.')
        except Exception as error:
            self._event('save', 'save', False, 'error', started, error=error)
            raise

    def close(self):
        # The previous Huawei executor force-closed the SSH child. Keep that
        # proven behavior instead of issuing a mode-sensitive quit/exit command.
        if self._closed:
            return
        self._closed = True
        try:
            if self.child is not None and self.child.isalive():
                self.child.close(force=True)
        except Exception:
            pass
