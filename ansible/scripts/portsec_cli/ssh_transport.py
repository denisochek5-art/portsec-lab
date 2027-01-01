#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import portsec_profile_pin
import pexpect


class SshLoginError(RuntimeError):
    pass


# ACTIONS-42: optional ssh_binary preserves vendor test/override support.

def password_ssh(
    host,
    user,
    password,
    ssh_options,
    prompt_pattern,
    connect_timeout=20,
    login_timeout=30,
    ssh_binary='/usr/bin/ssh',
):
    """Open password-authenticated OpenSSH session.

    Password is sent directly to the child process and is never placed in argv,
    an environment variable, an event record, or the returned session.
    """
    arguments = ['-tt']
    arguments.extend(list(ssh_options))
    arguments.append('{}@{}'.format(user, host))

    child = portsec_profile_pin.nested_spawn(pexpect, 
        ssh_binary,
        arguments,
        encoding='utf-8',
        codec_errors='replace',
        timeout=60,
    )
    child.delaybeforesend = 0.05

    state = child.expect(
        [
            r'(?i)password:\s*',
            r'(?i)permission denied',
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=connect_timeout,
    )
    if state != 0:
        tail = (child.before or '')[-1200:]
        child.close(force=True)
        raise SshLoginError(
            'SSH did not request password; state {}; output: {!r}'.format(
                state, tail
            )
        )

    child.sendline(password)

    state = child.expect(
        [
            prompt_pattern,
            r'(?i)permission denied',
            r'(?i)password:\s*',
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=login_timeout,
    )
    if state != 0:
        tail = (child.before or '')[-1200:]
        child.close(force=True)
        raise SshLoginError(
            'Device prompt was not received after password; state {}; output: {!r}'.format(
                state, tail
            )
        )

    password = None
    return child
