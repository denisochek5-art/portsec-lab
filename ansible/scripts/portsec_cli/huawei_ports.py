#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import re

HUAWEI_PHYSICAL_PORT = re.compile(
    r'^(?:(?:Eth(?:ernet)?|GE|XGE|FE|GigabitEthernet|XGigabitEthernet)'
    r'\d+/\d+/\d+)$', re.IGNORECASE,
)
HUAWEI_TRUNK_PORT = re.compile(r'^Eth-Trunk\d+$', re.IGNORECASE)
HUAWEI_ANY_PORT = re.compile(
    r'^(?:(?:Eth(?:ernet)?|GE|XGE|FE|GigabitEthernet|XGigabitEthernet)'
    r'\d+/\d+/\d+|Eth-Trunk\d+)$', re.IGNORECASE,
)

def is_huawei_physical_port(value):
    return bool(HUAWEI_PHYSICAL_PORT.fullmatch(str(value).strip()))

def is_huawei_port(value, allow_trunk=True):
    text = str(value).strip()
    pattern = HUAWEI_ANY_PORT if allow_trunk else HUAWEI_PHYSICAL_PORT
    return bool(pattern.fullmatch(text))

def _parts(value):
    text = str(value).strip()
    patterns = (
        (r'^GigabitEthernet(\d+/\d+/\d+)$', 'GigabitEthernet'),
        (r'^XGigabitEthernet(\d+/\d+/\d+)$', 'XGigabitEthernet'),
        (r'^Ethernet(\d+/\d+/\d+)$', 'Ethernet'),
        (r'^Eth(\d+/\d+/\d+)$', 'Ethernet'),
        (r'^GE(\d+/\d+/\d+)$', 'GigabitEthernet'),
        (r'^XGE(\d+/\d+/\d+)$', 'XGigabitEthernet'),
        (r'^FE(\d+/\d+/\d+)$', 'Ethernet'),
        (r'^Eth-Trunk(\d+)$', 'Eth-Trunk'),
    )
    for pattern, family in patterns:
        match = re.fullmatch(pattern, text, re.IGNORECASE)
        if match: return family, match.group(1)
    raise ValueError('Некорректный порт Huawei: {!r}'.format(value))

def huawei_config_name(value, allow_trunk=True):
    family, suffix = _parts(value)
    if family == 'Eth-Trunk':
        if not allow_trunk:
            raise ValueError('Huawei PORT SECURITY разрешён только для физического порта: {!r}'.format(value))
        return 'Eth-Trunk{}'.format(suffix)
    return '{}{}'.format(family, suffix)

def huawei_display_name(value, allow_trunk=True):
    family, suffix = _parts(value)
    if family == 'Eth-Trunk':
        if not allow_trunk:
            raise ValueError('Huawei PORT SECURITY разрешён только для физического порта: {!r}'.format(value))
        return 'Eth-Trunk {}'.format(suffix)
    return '{} {}'.format(family, suffix)
