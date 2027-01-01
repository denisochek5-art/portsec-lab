#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re

from .engine import CliSession
from .ssh_transport import password_ssh


PROMPT = r'(?m)^[^\r\n]+[>#]\s*$'
PRIVILEGED_PROMPT = r'#\s*$'
PAGER_RULES = [
    (r'(?i)--More--', ' '),
]
CLI_ERROR_PATTERN = re.compile(
    r'(?im)^\s*(?:%\s*)?(?:invalid input|incomplete command|ambiguous command|'
    r'unknown command|authorization failed|permission denied|error:)'
)

# Kept intentionally identical to the previously working Cisco transport.
# Host-key verification hardening is a separate migration.
SSH_OPTIONS = [
    '-o', 'ConnectTimeout=8',
    '-o', 'KexAlgorithms=+diffie-hellman-group1-sha1',
    '-o', 'HostKeyAlgorithms=+ssh-rsa',
    '-o', 'Ciphers=+aes128-cbc',
    '-o', 'PreferredAuthentications=password,keyboard-interactive',
    '-o', 'PubkeyAuthentication=no',
    '-o', 'StrictHostKeyChecking=no',
    '-o', 'UserKnownHostsFile=/dev/null',
    '-o', 'LogLevel=ERROR',
]


class CiscoSession(CliSession):
    def __init__(self, child):
        CliSession.__init__(
            self,
            child=child,
            vendor='cisco',
            prompt_pattern=PROMPT,
            privileged_prompt_pattern=PRIVILEGED_PROMPT,
            pager_rules=PAGER_RULES,
            error_pattern=CLI_ERROR_PATTERN,
            max_pages=200,
            metadata={
                'transport': 'openssh-password',
                'host_key_policy': 'legacy-insecure',
                'pager': '--More-- -> SPACE',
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
            login_timeout=30,
        )
        return cls(child)

    def disable_paging(self):
        return self.run(
            'terminal length 0',
            timeout=20,
            category='control',
        )

    def save(self):
        return self.run(
            'write memory',
            timeout=180,
            category='save',
        )
