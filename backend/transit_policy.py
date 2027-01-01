#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Conservative search-only classification of edge vs transit switch ports."""

import re


def _mac_key(value):
    return re.sub(r"[^0-9a-f]", "", str(value).lower())


def _role_record(explicit_roles, port):
    if not isinstance(explicit_roles, dict):
        return {}

    wanted = str(port).strip().lower()
    for key, value in explicit_roles.items():
        if str(key).strip().lower() != wanted:
            continue
        if isinstance(value, dict):
            return dict(value)
        if value:
            return {"role": str(value)}
    return {}


def classify_port_role(vendor, port, port_devices, explicit_roles=None):
    """Return a safe search classification.

    is_transit=True means the row may be shown for topology context, but it must
    never receive change actions.  Explicit trunk/uplink evidence wins.  A
    many-MAC shared segment is also treated as transit conservatively.
    """
    vendor = str(vendor or "").strip().lower()
    port = str(port or "").strip()
    port_lower = port.lower()

    unique_macs = set()
    vlans = set()
    for item in (port_devices or []):
        key = _mac_key(item.get("mac", "") if isinstance(item, dict) else "")
        if len(key) == 12:
            unique_macs.add(key)
        vlan = str(item.get("vlan", "") if isinstance(item, dict) else "").strip()
        if vlan and vlan != "—":
            vlans.add(vlan)

    explicit = _role_record(explicit_roles, port)
    explicit_role = str(explicit.get("role", "")).strip().lower()
    explicit_reason = str(explicit.get("reason", "")).strip()

    if explicit_role in {"transit", "trunk", "uplink"}:
        return {
            "role": "transit",
            "is_transit": True,
            "reason": explicit_reason or "explicit trunk/uplink",
            "unique_macs": len(unique_macs),
            "vlans": len(vlans),
        }

    # Aggregated logical links are never endpoint ports.
    if re.match(r"^(?:eth-trunk|port-channel|po)\d+", port_lower):
        return {
            "role": "transit",
            "is_transit": True,
            "reason": "aggregated uplink",
            "unique_macs": len(unique_macs),
            "vlans": len(vlans),
        }

    # Safety heuristic.  Even if a physical port is configured as access,
    # eight or more learned MACs means it is a shared/downstream segment and
    # change actions should not be offered from a MAC-search result.
    if len(unique_macs) >= 8:
        return {
            "role": "transit",
            "is_transit": True,
            "reason": "shared segment: {} MAC".format(len(unique_macs)),
            "unique_macs": len(unique_macs),
            "vlans": len(vlans),
        }

    if len(unique_macs) >= 4 and len(vlans) >= 4:
        return {
            "role": "transit",
            "is_transit": True,
            "reason": "multi-VLAN shared segment: {} MAC / {} VLAN".format(
                len(unique_macs), len(vlans)
            ),
            "unique_macs": len(unique_macs),
            "vlans": len(vlans),
        }

    # Explicit access evidence is useful for diagnostics, but the conservative
    # MAC-count rule above still takes precedence.
    if explicit_role in {"edge", "access", "endpoint"}:
        return {
            "role": "edge",
            "is_transit": False,
            "reason": explicit_reason or "explicit access port",
            "unique_macs": len(unique_macs),
            "vlans": len(vlans),
        }

    return {
        "role": "edge-candidate",
        "is_transit": False,
        "reason": "endpoint candidate",
        "unique_macs": len(unique_macs),
        "vlans": len(vlans),
    }
