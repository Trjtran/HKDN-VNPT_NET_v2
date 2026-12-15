#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ENTERPRISE SYSLOG GENERATOR - VER1.9

Devices:
- Firewall: FGT-EDGE-01 (FortiGate / FortiOS key-value style)
- Router  : ASR9K-R1 (Cisco ASR 9000 / IOS XR style, Layer 3 inter-VLAN routing)
- Switch 1: SW-ACC-01 (Cisco Catalyst 9300 / IOS XE style, Layer 2 access switch, default VLAN 10)
- Switch 2: SW-ACC-02 (Cisco Catalyst 9300 / IOS XE style, Layer 2 access switch, default VLAN 20)

Features:
- Generate simulated vendor-style syslog
- Generate correlated multi-device incidents (Scenario A, B, C) with internal scenario metadata
- Filter by device and event
- Save logs to file
- Send logs through UDP
- Display generation, scenario, correlation, and UDP statistics

IMPORTANT:
This is a log simulator.
It does not produce logs captured from real devices.
Cisco PRI facility, FortiGate SIM log IDs, custom event/ACL names,
and simulated correlation IDs/attempt IDs are simulation values, not claims
of official vendor device IDs or real enterprise topology.
Python datetime has microsecond precision; eventtime is converted to
nanoseconds by scaling microseconds (* 1_000), not true nanosecond hardware
clock precision.
UDP sendto() counting only reflects packets handed to the OS socket layer;
it does NOT guarantee that Logstash or any downstream collector received or parsed them.

ARCHITECTURAL BOUNDARIES & SIMULATION ASSUMPTIONS:
- FGT-EDGE-01 : Simulated perimeter/zone firewall (FortiOS key-value style).
- ASR9K-R1    : Simulated Layer 3 router (IOS XR style) performing inter-VLAN routing
                and enforcing simulated Layer 3 ACLs (e.g., INTERVLAN-IN).
- SW-ACC-01   : Simulated Layer 2 access switch (IOS XE style), default VLAN 10.
- SW-ACC-02   : Simulated Layer 2 access switch (IOS XE style), default VLAN 20.
                Both switches expose GigabitEthernet1/0/1..48 and TenGigabitEthernet1/1/1
                without assuming identical physical port roles or unverified hardware wiring.
                MAC learning on SW-ACC-02 is NOT proof of successful application
                or server access.

ASSUMED TOPOLOGY FOR SCENARIO A (rogue_host_scan):
- SW-ACC-01 (Layer 2, VLAN 10) hosts rogue workstation 192.168.10.25
  (MAC 0011.2233.4455) on GigabitEthernet1/0/12.
- Intra-VLAN traffic between 192.168.10.25 and 192.168.10.50 stays within VLAN 10
  on SW-ACC-01 and is NOT assumed to traverse FGT-EDGE-01.
- Therefore, SW-ACC-01 dai_drop and psecure_violation share corr_id (SCEN-A),
  while FGT-EDGE-01 port_scan / deny_traffic (targeting 198.51.100.50 with no
  intra-VLAN traversal claim) and independent SW-ACC-02 stp_block / ASR9K-R1
  cpu_high use correlation_id=None. All records emitted within this scenario
  carry internal metadata scenario_name="scenario_a" without appending metadata
  into the outgoing syslog payload.

ASSUMED TOPOLOGY FOR SCENARIO B (uplink_flap):
- Switch 1 (SW-ACC-01) uplink interface : TenGigabitEthernet1/1/1
- Router (ASR9K-R1) facing interface    : TenGigE0/0/0/0
- Router OSPF neighbor IP               : 10.255.0.2
- Preserves ordered sequence: uplink Down (SW -> RTR), OSPF FULL->DOWN,
  uplink Up (SW -> RTR), and OSPF DOWN->FULL under scenario_name="scenario_b".

ASSUMED TOPOLOGY FOR SCENARIO C (unauthorized_inter_vlan_access):
- Switch 1 (SW-ACC-01, Layer 2) hosts workstation in VLAN 10 on GigabitEthernet1/0/15
  (Source IP: 192.168.10.35, Source MAC: 0011.2233.6677).
- Router (ASR9K-R1, Layer 3) performs inter-VLAN routing between VLAN 10 and VLAN 20
  and enforces ACL INTERVLAN-IN (ATTEMPT-001: denies tcp 192.168.10.35 ->
  192.168.20.50 dport=445) as the primary scenario event.
- DAI Drop on SW-ACC-01 is emitted as an independent event (correlation_id=None,
  attempt_id=None) unless an explicit correlation basis is provided, and is NOT
  treated by default as the same action as, or causal of, the Router ACL Deny.
- Because FGT-EDGE-01 is not assumed inline on inter-VLAN traffic between
  192.168.10.35 and 192.168.20.50, Firewall deny_traffic (dstport=3389) is emitted
  as an independent event (correlation_id=None, attempt_id=None).
- Switch 2 (SW-ACC-02, Layer 2) hosts server zone in VLAN 20 on GigabitEthernet1/0/24
  (Server MAC: 0022.4466.8800) and emits mac_learning (correlation_id=None,
  attempt_id=None) without claiming server reachability or blocking.
- All records generated in this scenario carry internal metadata
  scenario_name="scenario_c" (or "none" when running standalone/random logs).
"""

import argparse
import ipaddress
import math
import random
import re
import socket

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path


# ============================================================
# 1. DEVICE CONFIGURATION & ASSUMED CORRELATION TOPOLOGY
# ============================================================

DEVICE_HOSTS = {
    "firewall": "FGT-EDGE-01",
    "router": "ASR9K-R1",
    "switch1": "SW-ACC-01",
    "switch2": "SW-ACC-02",
}

HOST_TO_DEVICE = {v: k for k, v in DEVICE_HOSTS.items()}

# Switch default Layer 2 VLAN assignments (consistent across random & incident logs)
SWITCH_DEFAULT_VLAN = {
    "SW-ACC-01": 10,  # Default Layer 2 access VLAN for SW-ACC-01 in simulation
    "SW-ACC-02": 20,  # Default Layer 2 access VLAN for SW-ACC-02 in simulation
}

SWITCH_HOST_TO_KEY = {
    "SW-ACC-01": "switch1",
    "SW-ACC-02": "switch2",
}

DEVICE_INTERFACES = {
    "firewall": {
        "port1",
        "port2",
        "wan1",
        "internal",
        "dmz",
    },
    "router": {
        "GigabitEthernet0/0/0/0",
        "GigabitEthernet0/0/0/1",
        "TenGigE0/0/0/0",
    },
    "switch1": {
        "TenGigabitEthernet1/1/1",
        *(f"GigabitEthernet1/0/{i}" for i in range(1, 49)),
    },
    "switch2": {
        "TenGigabitEthernet1/1/1",
        *(f"GigabitEthernet1/0/{i}" for i in range(1, 49)),
    },
}

SCENARIO_NAME_MAP = {
    "rogue_host_scan": "scenario_a",
    "uplink_flap": "scenario_b",
    "unauthorized_inter_vlan_access": "scenario_c",
}

# Assumed topology constants for Scenario A (rogue_host_scan)
ASSUMED_ROGUE_SCAN_TOPOLOGY = {
    "rogue_ip": "192.168.10.25",
    "rogue_mac": "0011.2233.4455",
    "access_port": "GigabitEthernet1/0/12",
    "access_vlan": 10,
    "intra_vlan_peer_ip": "192.168.10.50",
    "fw_independent_dst_ip": "198.51.100.50",
    "rootguard_port": "GigabitEthernet1/0/48",
    "rootguard_vlan": 20,
    "superior_bpdu_bridge": "00aa.bbcc.ddee",
}

# Assumed topology constants for Scenario B (uplink_flap)
ASSUMED_UPLINK_TOPOLOGY = {
    "switch_device": "switch1",
    "switch_uplink_port": "TenGigabitEthernet1/1/1",
    "router_device": "router",
    "router_interface": "TenGigE0/0/0/0",
    "ospf_neighbor": "10.255.0.2",
}

# Assumed topology constants for Scenario C (unauthorized_inter_vlan_access)
ASSUMED_INTER_VLAN_TOPOLOGY = {
    "src_ip": "192.168.10.35",
    "src_mac": "0011.2233.6677",
    "src_switch": "switch1",
    "src_port": "GigabitEthernet1/0/15",
    "src_vlan": 10,
    "dst_ip": "192.168.20.50",
    "dst_vlan": 20,
    "dst_switch": "switch2",
    "server_interface": "GigabitEthernet1/0/24",
    "server_mac": "0022.4466.8800",
    "router_acl": "INTERVLAN-IN",
    "proto": "tcp",
    "proto_num": 6,
    "router_dport": 445,
    "firewall_dport": 3389,
}

# Simulated Cisco syslog facility.
# PRI = facility * 8 + severity
CISCO_FACILITY = 23

# Reusable simulated topology values (not production network configuration).
ROUTER_OSPF_NEIGHBORS = ("10.255.0.2", "10.255.0.3", "172.16.254.2")
ROUTER_DEFAULT_ACL = "INTERVLAN-IN"
ROUTER_DEFAULT_ACL_SRC_IP = ASSUMED_INTER_VLAN_TOPOLOGY["src_ip"]
ROUTER_DEFAULT_ACL_DST_IP = ASSUMED_INTER_VLAN_TOPOLOGY["dst_ip"]
ROUTER_ADJACENCY_FORMED = "Adjacency formed"
ROUTER_IFACE_UPLINK = ASSUMED_UPLINK_TOPOLOGY["router_interface"]
SWITCH_IFACE_UPLINK = ASSUMED_UPLINK_TOPOLOGY["switch_uplink_port"]

LOCAL_TZ = timezone(timedelta(hours=7))
UNIX_EPOCH_LOCAL = datetime(1970, 1, 1, tzinfo=timezone.utc).astimezone(LOCAL_TZ)


@dataclass(frozen=True)
class LogRecord:
    """Internal log representation carrying scenario metadata outside syslog payload."""

    timestamp: datetime
    syslog_line: str
    device: str
    event: str
    scenario_name: str = "none"
    correlation_id: str | None = None
    attempt_id: str | None = None


# ============================================================
# 2. EVENT PROFILES
# ============================================================

LOG_PROFILE = {
    "firewall": {
        "high_freq": {
            "weight": 0.75,
            "interval_range": (0.05, 0.40),
            "events": [
                "allow_traffic",
                "deny_traffic",
                "port_scan",
                "dos",
            ],
            "event_weights": [0.60, 0.25, 0.09, 0.06],
        },
        "intermittent": {
            "weight": 0.18,
            "interval_range": (2.0, 20.0),
            "events": ["vpn_login", "ha_failover"],
            "event_weights": [0.75, 0.25],
        },
        "periodic": {
            "weight": 0.07,
            "interval_range": (15.0, 60.0),
            "events": ["allow_traffic"],
            "event_weights": [1.0],
        },
    },

    "switch1": {
        "high_freq": {
            "weight": 0.25,
            "interval_range": (0.10, 0.80),
            "events": ["dai_drop", "psecure_violation"],
            "event_weights": [0.70, 0.30],
        },
        "intermittent": {
            "weight": 0.60,
            "interval_range": (1.5, 15.0),
            "events": [
                "err_disable",
                "stp_block",
                "mac_learning",
                "psecure_violation",
                "if_updown",
            ],
            "event_weights": [0.28, 0.22, 0.24, 0.14, 0.12],
        },
        "periodic": {
            "weight": 0.15,
            "interval_range": (10.0, 45.0),
            "events": ["dai_drop", "stp_block"],
            "event_weights": [0.60, 0.40],
        },
    },

    "switch2": {
        "high_freq": {
            "weight": 0.25,
            "interval_range": (0.10, 0.80),
            "events": ["dai_drop", "psecure_violation"],
            "event_weights": [0.70, 0.30],
        },
        "intermittent": {
            "weight": 0.60,
            "interval_range": (1.5, 15.0),
            "events": [
                "err_disable",
                "stp_block",
                "mac_learning",
                "psecure_violation",
                "if_updown",
                "server_port_observation",
            ],
            "event_weights": [0.24, 0.18, 0.20, 0.12, 0.10, 0.16],
        },
        "periodic": {
            "weight": 0.15,
            "interval_range": (10.0, 45.0),
            "events": ["dai_drop", "stp_block"],
            "event_weights": [0.60, 0.40],
        },
    },

    "router": {
        "high_freq": {
            "weight": 0.20,
            "interval_range": (0.15, 1.00),
            "events": ["ospf_adj", "if_updown", "cpu_high"],
            "event_weights": [0.45, 0.35, 0.20],
        },
        "intermittent": {
            "weight": 0.60,
            "interval_range": (2.0, 20.0),
            "events": [
                "dhcp_assign",
                "if_updown",
                "ospf_adj",
                "cfg_change",
                "acl_deny",
            ],
            "event_weights": [0.40, 0.22, 0.18, 0.10, 0.10],
        },
        "periodic": {
            "weight": 0.20,
            "interval_range": (10.0, 60.0),
            "events": ["dhcp_assign", "ospf_adj"],
            "event_weights": [0.70, 0.30],
        },
    },
}


DEVICE_EVENTS = {
    device: {
        event
        for group in groups.values()
        for event in group["events"]
    }
    for device, groups in LOG_PROFILE.items()
}


# ============================================================
# 3. VALIDATION AND TIME FUNCTIONS
# ============================================================

def validate_positive_finite_number(value, field_name="value"):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"Gia tri {field_name} '{value}' phai la so thuc hop le."
        )
    if not math.isfinite(value) or value <= 0:
        raise ValueError(
            f"Gia tri {field_name} '{value}' phai la so huu han va lon hon 0."
        )


def validate_ipv4_address(ip_value, field_name="ip"):
    if ip_value is None:
        return
    try:
        addr = ipaddress.ip_address(str(ip_value).strip())
    except ValueError as exc:
        raise ValueError(
            f"Gia tri {field_name} '{ip_value}' khong phai dia chi IPv4 hop le."
        ) from exc

    if addr.version != 4:
        raise ValueError(
            f"Gia tri {field_name} '{ip_value}' phai la IPv4 (hien tai version {addr.version})."
        )


def validate_mac_address(mac_value, field_name="mac"):
    if mac_value is None:
        return
    mac_str = str(mac_value).strip()
    if not re.fullmatch(r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}", mac_str):
        raise ValueError(
            f"Dinh dang {field_name} '{mac_value}' khong hop le (yeu cau dang xxxx.xxxx.xxxx)."
        )


def validate_interface_for_device(device_or_host, iface_value):
    if iface_value is None:
        return
    device_key = HOST_TO_DEVICE.get(device_or_host, device_or_host)
    valid_ifaces = DEVICE_INTERFACES.get(device_key)
    if valid_ifaces is not None and iface_value not in valid_ifaces:
        raise ValueError(
            f"Interface '{iface_value}' khong hop le cho thiet bi '{device_or_host}' ({device_key})."
        )


def validate_udp_port(port_value):
    if not isinstance(port_value, int) or isinstance(port_value, bool) or not (1 <= port_value <= 65535):
        raise ValueError(
            f"UDP port '{port_value}' khong hop le. Port phai la so nguyen trong khoang 1..65535."
        )


def validate_interval_range(interval_value):
    if interval_value is None:
        return
    if not isinstance(interval_value, (tuple, list)) or len(interval_value) != 2:
        raise ValueError("Interval phai gom dung 2 gia tri (MIN, MAX).")
    low, high = interval_value
    validate_positive_finite_number(low, field_name="interval MIN")
    if isinstance(high, bool) or not isinstance(high, (int, float)) or not math.isfinite(high) or high < low:
        raise ValueError(
            f"Interval ({low}, {high}) khong hop le. Yeu cau MIN > 0 huu han va MAX >= MIN huu han."
        )


def validate_device_event(device, event):
    if device is not None and device not in DEVICE_EVENTS:
        raise ValueError(
            f"Device '{device}' khong hop le. "
            f"Devices hop le: {sorted(DEVICE_EVENTS.keys())}"
        )

    if not event:
        return

    if device:
        if event not in DEVICE_EVENTS[device]:
            raise ValueError(
                f"Event '{event}' khong hop le cho thiet bi '{device}'. "
                f"Events hop le cho {device}: {sorted(DEVICE_EVENTS[device])}"
            )
    else:
        all_events = set().union(*DEVICE_EVENTS.values())
        if event not in all_events:
            raise ValueError(
                f"Event '{event}' khong ton tai tren bat ky thiet bi nao. "
                f"Events hop le: {sorted(all_events)}"
            )


def validate_switch_topology(hostname, vlan=None, port=None, mac=None, ip=None, event=None):
    # Validate switch attributes without assuming identical port roles across switches
    # unless explicitly configured.
    device_key = SWITCH_HOST_TO_KEY.get(hostname)
    if device_key and event is not None:
        validate_device_event(device_key, event)

    if vlan is not None:
        if isinstance(vlan, bool) or not isinstance(vlan, int) or not 1 <= vlan <= 4094:
            raise ValueError(
                f"VLAN '{vlan}' khong hop le. VLAN ID phai la so nguyen trong khoang 1..4094."
            )

    if port is not None:
        validate_interface_for_device(hostname, port)

    validate_mac_address(mac, field_name="mac")
    validate_ipv4_address(ip, field_name="ip")


def time_factor(hour):
    if 8 <= hour <= 17:
        return 1.6

    if 18 <= hour <= 22:
        return 1.0

    return 0.35


def format_syslog_ts(dt):
    return (
        f"{dt.strftime('%b')} "
        f"{dt.day:2d} "
        f"{dt.strftime('%H:%M:%S')}"
    )


def get_eventtime_ns(dt):
    if dt.tzinfo is None:
        aware_dt = dt.replace(tzinfo=LOCAL_TZ)
    else:
        aware_dt = dt.astimezone(LOCAL_TZ)

    delta = aware_dt - UNIX_EPOCH_LOCAL
    total_us = (
        (delta.days * 86_400 + delta.seconds) * 1_000_000
        + delta.microseconds
    )

    return total_us * 1_000


# ============================================================
# 4. CISCO SYSLOG FUNCTIONS
# ============================================================

def cisco_pri(ts, hostname, mnemonic, message, severity):
    if not 0 <= severity <= 7:
        raise ValueError("Severity phai nam trong khoang 0-7")

    pri = CISCO_FACILITY * 8 + severity

    return (
        f"<{pri}>{ts} {hostname} "
        f"{mnemonic}: {message}"
    )


def _format_cisco_corr_suffix(correlation_id=None, attempt_id=None):
    parts = []
    if correlation_id:
        parts.append(f"corr_id={correlation_id}")
    if attempt_id:
        parts.append(f"attempt_id={attempt_id}")
    return f" [{' '.join(parts)}]" if parts else ""


# ============================================================
# 5. ROUTER LOG GENERATOR
# ============================================================

def make_router_log(ts, hostname, event, burst, **options):
    """Render a router event; optional event attributes are passed by keyword."""
    iface = options.get("iface")
    neighbor = options.get("neighbor")
    state = options.get("state")
    ospf_old = options.get("ospf_old")
    ospf_new = options.get("ospf_new")
    ospf_reason = options.get("ospf_reason")
    acl_name = options.get("acl_name")
    src_ip = options.get("src_ip")
    dst_ip = options.get("dst_ip")
    proto = options.get("proto")
    dst_port = options.get("dst_port")
    correlation_id = options.get("correlation_id")
    attempt_id = options.get("attempt_id")
    unknown_options = set(options) - {
        "iface", "neighbor", "state", "ospf_old", "ospf_new",
        "ospf_reason", "acl_name", "src_ip", "dst_ip", "proto",
        "dst_port", "correlation_id", "attempt_id",
    }
    if unknown_options:
        raise TypeError(f"Unexpected router log options: {sorted(unknown_options)}")

    validate_device_event("router", event)

    iface = iface or random.choice([
        "GigabitEthernet0/0/0/0",
        "GigabitEthernet0/0/0/1",
        ROUTER_IFACE_UPLINK,
    ])
    validate_interface_for_device("router", iface)

    neighbor = neighbor or random.choice(ROUTER_OSPF_NEIGHBORS)
    validate_ipv4_address(neighbor, field_name="ospf_neighbor")

    client_ip = f"192.168.20.{random.randint(10, 200)}"
    validate_ipv4_address(client_ip, field_name="dhcp_client_ip")

    mac = (
        f"aabb.cc00."
        f"{random.randint(10, 99):02d}"
        f"{random.randint(10, 99):02d}"
    )
    validate_mac_address(mac, field_name="dhcp_client_mac")

    corr_suffix = _format_cisco_corr_suffix(correlation_id, attempt_id)

    if event == "if_updown":

        resolved_state = state or (
            "down"
            if burst
            else random.choice(["up", "down"])
        )

        return cisco_pri(
            ts,
            hostname,
            "%PKT_INFRA-LINK-3-UPDOWN",
            (
                f"Interface {iface}, changed state to {resolved_state}"
                f"{corr_suffix}"
            ),
            3,
        )

    if event == "ospf_adj":

        if ospf_old and ospf_new:
            old = ospf_old
            new = ospf_new
            reason = ospf_reason or (
                "Neighbor Down: Interface down or detached"
                if new == "DOWN"
                else ROUTER_ADJACENCY_FORMED
            )
        else:
            old, new, reason = (
                ("FULL", "DOWN", "Neighbor Down: Dead timer expired")
                if burst
                else ("EXSTART", "FULL", ROUTER_ADJACENCY_FORMED)
            )

        return cisco_pri(
            ts,
            hostname,
            "%ROUTING-OSPF-5-ADJCHG",
            (
                f"Process 1, Nbr {neighbor} on {iface} "
                f"from {old} to {new}, {reason}"
                f"{corr_suffix}"
            ),
            5,
        )

    if event == "acl_deny":

        resolved_acl = acl_name or ROUTER_DEFAULT_ACL
        resolved_src = src_ip or ROUTER_DEFAULT_ACL_SRC_IP
        resolved_dst = dst_ip or ROUTER_DEFAULT_ACL_DST_IP
        resolved_proto = proto or "tcp"
        resolved_dport = dst_port if dst_port is not None else 445

        validate_ipv4_address(resolved_src, field_name="src_ip")
        validate_ipv4_address(resolved_dst, field_name="dst_ip")

        return cisco_pri(
            ts,
            hostname,
            "%ACL-4-SIM_ACL_DENY",
            (
                f"ACL {resolved_acl} denied {resolved_proto} "
                f"{resolved_src} -> {resolved_dst} dport={resolved_dport} "
                f"action=deny{corr_suffix}"
            ),
            4,
        )

    if event == "dhcp_assign":

        return cisco_pri(
            ts,
            hostname,
            "%IP-DHCP-6-LEASE",
            (
                f"DHCP lease assigned, address {client_ip}, "
                f"client-id {mac}{corr_suffix}"
            ),
            6,
        )

    if event == "cfg_change":

        return cisco_pri(
            ts,
            hostname,
            "%SYS-5-CONFIG_I",
            (
                "Configured from console by admin (192.168.1.10)"
                f"{corr_suffix}"
            ),
            5,
        )

    if event == "cpu_high":

        cpu = (
            random.randint(82, 96)
            if burst
            else random.randint(60, 80)
        )

        return cisco_pri(
            ts,
            hostname,
            "%SYS-4-CPUHOG",
            (
                f"Process CPU utilization reached {cpu} percent"
                f"{corr_suffix}"
            ),
            4,
        )

    raise ValueError(
        f"Router event chua duoc ho tro: {event}"
    )


# ============================================================
# 6. SWITCH LOG GENERATOR (LAYER 2 ACCESS SWITCHES)
# ============================================================

def _resolve_switch_vlan(hostname, vlan):
    if vlan is not None:
        return vlan
    return SWITCH_DEFAULT_VLAN.get(hostname, 10)


def make_switch_log(ts, hostname, event, burst, **options):
    """Render a switch event; optional event attributes are passed by keyword."""
    port = options.get("port")
    source_mac = options.get("source_mac")
    source_ip = options.get("source_ip")
    bpdu_sender_mac = options.get("bpdu_sender_mac")
    vlan = options.get("vlan")
    state = options.get("state")
    server_ip = options.get("server_ip")
    server_mac = options.get("server_mac")
    learned_mac = options.get("learned_mac")
    correlation_id = options.get("correlation_id")
    attempt_id = options.get("attempt_id")
    unknown_options = set(options) - {
        "port", "source_mac", "source_ip", "bpdu_sender_mac", "vlan",
        "state", "server_ip", "server_mac", "learned_mac",
        "correlation_id", "attempt_id",
    }
    if unknown_options:
        raise TypeError(f"Unexpected switch log options: {sorted(unknown_options)}")

    switch_key = SWITCH_HOST_TO_KEY.get(hostname)
    if switch_key:
        validate_device_event(switch_key, event)

    resolved_vlan = _resolve_switch_vlan(hostname, vlan)

    if port is None:
        if hostname == "SW-ACC-02" and event == "server_port_observation":
            port = ASSUMED_INTER_VLAN_TOPOLOGY["server_interface"]
        else:
            port = f"GigabitEthernet1/0/{random.randint(1, 48)}"

    if hostname == "SW-ACC-02":
        default_mac = (
            f"0022.4466."
            f"{random.randint(10, 99):02d}"
            f"{random.randint(10, 99):02d}"
        )
        default_ip = f"192.168.20.{random.randint(50, 99)}"
    else:
        default_mac = (
            f"0011.2233."
            f"{random.randint(10, 99):02d}"
            f"{random.randint(10, 99):02d}"
        )
        default_ip = f"192.168.10.{random.randint(10, 200)}"

    resolved_mac = source_mac or default_mac
    resolved_ip = source_ip or default_ip

    if event == "mac_learning":
        mac_addr = learned_mac or server_mac or resolved_mac
    else:
        mac_addr = learned_mac or resolved_mac

    validate_switch_topology(
        hostname,
        vlan=resolved_vlan,
        port=port,
        mac=mac_addr,
        ip=resolved_ip,
        event=event,
    )
    validate_mac_address(bpdu_sender_mac, field_name="bpdu_sender_mac")
    validate_mac_address(server_mac, field_name="server_mac")
    validate_ipv4_address(server_ip, field_name="server_ip")

    corr_suffix = _format_cisco_corr_suffix(correlation_id, attempt_id)

    if event == "if_updown":

        resolved_state = state or (
            "down"
            if burst
            else random.choice(["up", "down"])
        )

        return cisco_pri(
            ts,
            hostname,
            "%LINK-3-UPDOWN",
            (
                f"Interface {port} (VLAN {resolved_vlan}), "
                f"changed state to {resolved_state}"
                f"{corr_suffix}"
            ),
            3,
        )

    if event == "err_disable":

        reason = random.choice([
            "bpduguard",
            "psecure-violation",
        ])

        return cisco_pri(
            ts,
            hostname,
            "%PM-4-ERR_DISABLE",
            (
                f"{reason} error detected on {port} (VLAN {resolved_vlan}), "
                f"putting {port} in err-disable state"
                f"{corr_suffix}"
            ),
            4,
        )

    if event == "psecure_violation":

        return cisco_pri(
            ts,
            hostname,
            "%PORT_SECURITY-2-PSECURE_VIOLATION",
            (
                f"Security violation, MAC {resolved_mac} "
                f"on interface {port} vlan {resolved_vlan}{corr_suffix}"
            ),
            2,
        )

    if event == "stp_block":

        resolved_bpdu = bpdu_sender_mac or "00aa.bbcc.ddee"
        validate_mac_address(resolved_bpdu, field_name="bpdu_sender_mac")

        return cisco_pri(
            ts,
            hostname,
            "%SPANTREE-2-ROOTGUARD_BLOCK",
            (
                f"Superior BPDU received from bridge "
                f"{resolved_bpdu}; "
                f"Root Guard blocking port {port} "
                f"on VLAN {resolved_vlan}{corr_suffix}"
            ),
            2,
        )

    if event == "mac_learning":

        return cisco_pri(
            ts,
            hostname,
            "%SW_MATM-6-SIM_MAC_LEARNED",
            (
                f"Dynamic MAC {mac_addr} learned on interface {port}, "
                f"vlan {resolved_vlan}{corr_suffix}"
            ),
            6,
        )

    if event == "dai_drop":

        count = (
            random.randint(5, 30)
            if burst
            else 1
        )

        return cisco_pri(
            ts,
            hostname,
            "%SW_DAI-4-DHCP_SNOOPING_DENY",
            (
                f"{count} invalid ARP packets dropped "
                f"on {port}, vlan {resolved_vlan}, "
                f"src_ip={resolved_ip}, "
                f"src_mac={resolved_mac}, action=drop{corr_suffix}"
            ),
            4,
        )

    if event == "server_port_observation":

        srv_ip = server_ip or ASSUMED_INTER_VLAN_TOPOLOGY["dst_ip"]
        srv_mac = server_mac or ASSUMED_INTER_VLAN_TOPOLOGY["server_mac"]
        validate_switch_topology(
            hostname,
            vlan=resolved_vlan,
            port=port,
            mac=srv_mac,
            ip=srv_ip,
            event=event,
        )

        return cisco_pri(
            ts,
            hostname,
            "%SW_L2-6-SIM_SERVER_PORT_OBS",
            (
                f"Simulated L2 port observation on {port}, vlan {resolved_vlan}, "
                f"server_ip={srv_ip}, server_mac={srv_mac}, "
                f"note=L2_access_port_state_only{corr_suffix}"
            ),
            6,
        )

    raise ValueError(
        f"Switch event chua duoc ho tro: {event}"
    )


# ============================================================
# 7. FIREWALL LOG GENERATOR
# ============================================================

def make_firewall_log(
    hostname,
    event,
    burst,
    log_dt=None,
    src_ip=None,
    dst_ip=None,
    dst_port=None,
    proto=None,
    service=None,
    correlation_id=None,
    attempt_id=None,
):

    validate_device_event("firewall", event)

    if log_dt is None:
        log_dt = datetime.now(LOCAL_TZ)

    if log_dt.tzinfo is None:
        aware_dt = log_dt.replace(tzinfo=LOCAL_TZ)
    else:
        aware_dt = log_dt.astimezone(LOCAL_TZ)

    time_part = aware_dt.strftime("%H:%M:%S")
    date_part = aware_dt.strftime("%Y-%m-%d")

    eventtime = get_eventtime_ns(aware_dt)

    src_ip = src_ip or random.choice([
        "198.51.100.25",
        "198.51.100.77",
        "203.0.113.88",
        "203.0.113.99",
    ])
    validate_ipv4_address(src_ip, field_name="src_ip")

    dst_ip = dst_ip or (
        f"192.168.10.{random.randint(5, 50)}"
    )
    validate_ipv4_address(dst_ip, field_name="dst_ip")

    src_port = random.randint(1024, 65000)

    if dst_port is not None:
        resolved_dport = dst_port
    elif burst:
        resolved_dport = random.choice([22, 53, 80, 443, 445, 3389])
    else:
        resolved_dport = random.choice([53, 80, 443])

    policy_id = random.randint(1, 20)

    devid = "FGT00000000000001"

    logid_map = {
        "allow_traffic": "SIM000000001",
        "deny_traffic": "SIM000000002",
        "port_scan": "SIM000000003",
        "dos": "SIM000000004",
        "vpn_login": "SIM000000005",
        "ha_failover": "SIM000000006",
    }

    logid = logid_map[event]

    service_map = {
        22: ("SSH", 6),
        53: ("DNS", 17),
        80: ("HTTP", 6),
        443: ("HTTPS", 6),
        445: ("SMB", 6),
        3389: ("RDP", 6),
    }

    default_service, default_proto = service_map.get(
        resolved_dport,
        ("TCP", 6),
    )
    resolved_service = service or default_service
    resolved_proto = proto if proto is not None else default_proto

    corr_parts = []
    if correlation_id:
        corr_parts.append(f'corr_id="{correlation_id}"')
    if attempt_id:
        corr_parts.append(f'attempt_id="{attempt_id}"')
    corr_field = f" {' '.join(corr_parts)}" if corr_parts else ""

    common = (
        f'date="{date_part}" '
        f'time="{time_part}" '
        f'devname="{hostname}" '
        f'devid="{devid}" '
        f'eventtime="{eventtime}" '
        f'tz="+0700" '
        f'logid="{logid}"'
    )

    if event == "allow_traffic":

        return (
            f'{common} '
            f'type="traffic" '
            f'subtype="forward" '
            f'level="notice" '
            f'srcip={src_ip} '
            f'srcport={src_port} '
            f'dstip={dst_ip} '
            f'dstport={resolved_dport} '
            f'proto={resolved_proto} '
            f'action="accept" '
            f'policyid={policy_id} '
            f'service="{resolved_service}" '
            f'sentbyte={random.randint(200, 90000)} '
            f'rcvdbyte={random.randint(200, 90000)}'
            f'{corr_field}'
        )

    if event == "deny_traffic":

        return (
            f'{common} '
            f'type="traffic" '
            f'subtype="forward" '
            f'level="warning" '
            f'srcip={src_ip} '
            f'srcport={src_port} '
            f'dstip={dst_ip} '
            f'dstport={resolved_dport} '
            f'proto={resolved_proto} '
            f'action="deny" '
            f'policyid={policy_id} '
            f'service="{resolved_service}"'
            f'{corr_field}'
        )

    if event == "port_scan":

        return (
            f'{common} '
            f'type="utm" '
            f'subtype="ips" '
            f'eventtype="signature" '
            f'level="warning" '
            f'srcip={src_ip} '
            f'dstip={dst_ip} '
            f'attack="Port.Scan" '
            f'action="dropped" '
            f'msg="Port scan behavior detected"'
            f'{corr_field}'
        )

    if event == "dos":

        rate = (
            random.randint(3500, 9500)
            if burst
            else random.randint(800, 2500)
        )

        return (
            f'{common} '
            f'type="utm" '
            f'subtype="dos" '
            f'level="alert" '
            f'srcip={src_ip} '
            f'dstip={dst_ip} '
            f'attack="tcp_syn_flood" '
            f'count={rate} '
            f'action="detected" '
            f'msg="DoS anomaly detected"'
            f'{corr_field}'
        )

    if event == "vpn_login":

        vpn_ip = (
            f"172.16.5.{random.randint(2, 250)}"
        )
        validate_ipv4_address(vpn_ip, field_name="vpn_assigned_ip")

        return (
            f'{common} '
            f'type="event" '
            f'subtype="vpn" '
            f'level="notice" '
            f'logdesc="SSL VPN user login successful" '
            f'user="lab_user" '
            f'srcip={src_ip} '
            f'assignedip={vpn_ip} '
            f'action="tunnel-up"'
            f'{corr_field}'
        )

    if event == "ha_failover":

        return (
            f'{common} '
            f'type="event" '
            f'subtype="ha" '
            f'level="warning" '
            f'logdesc="HA status changed" '
            f'msg="HA role changed; '
            f'local unit is now secondary"'
            f'{corr_field}'
        )

    raise ValueError(
        f"Firewall event chua duoc ho tro: {event}"
    )


# ============================================================
# 8. UNIFIED LOG RENDERING
# ============================================================

def render_log(
    device,
    ts,
    event,
    burst,
    log_dt=None,
    **kwargs,
):

    validate_device_event(device, event)

    hostname = DEVICE_HOSTS[device]

    if device == "firewall":

        return make_firewall_log(
            hostname,
            event,
            burst,
            log_dt=log_dt,
            **kwargs,
        )

    if device in ("switch1", "switch2"):

        return make_switch_log(
            ts,
            hostname,
            event,
            burst,
            **kwargs,
        )

    return make_router_log(
        ts,
        hostname,
        event,
        burst,
        **kwargs,
    )


# ============================================================
# 9. CORRELATED INCIDENT SCENARIOS
# ============================================================

def build_correlated_scenario(scenario, start_dt, scenario_seq=1):

    scenario_name = SCENARIO_NAME_MAP.get(scenario)
    if not scenario_name:
        raise ValueError(f"Scenario khong hop le: {scenario}")

    records = []

    t = start_dt
    ts_tag = start_dt.strftime("%Y%m%d%H%M%S")

    if scenario == "rogue_host_scan":

        corr_id = f"SCEN-A-{ts_tag}-{scenario_seq}"

        topo = ASSUMED_ROGUE_SCAN_TOPOLOGY
        rogue_ip = topo["rogue_ip"]
        rogue_mac = topo["rogue_mac"]
        access_port = topo["access_port"]
        access_vlan = topo["access_vlan"]
        fw_dst_ip = topo["fw_independent_dst_ip"]
        rootguard_port = topo["rootguard_port"]
        rootguard_vlan = topo["rootguard_vlan"]
        superior_bpdu_bridge = topo["superior_bpdu_bridge"]

        line_1 = make_switch_log(
            format_syslog_ts(t),
            DEVICE_HOSTS["switch1"],
            "dai_drop",
            True,
            port=access_port,
            source_mac=rogue_mac,
            source_ip=rogue_ip,
            vlan=access_vlan,
            correlation_id=corr_id,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_1,
                device="switch1",
                event="dai_drop",
                scenario_name=scenario_name,
                correlation_id=corr_id,
            )
        )

        t += timedelta(seconds=1)

        line_2 = make_switch_log(
            format_syslog_ts(t),
            DEVICE_HOSTS["switch1"],
            "psecure_violation",
            True,
            port=access_port,
            source_mac=rogue_mac,
            vlan=access_vlan,
            correlation_id=corr_id,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_2,
                device="switch1",
                event="psecure_violation",
                scenario_name=scenario_name,
                correlation_id=corr_id,
            )
        )

        t += timedelta(seconds=1)

        line_3 = make_firewall_log(
            DEVICE_HOSTS["firewall"],
            "port_scan",
            True,
            t,
            src_ip=rogue_ip,
            dst_ip=fw_dst_ip,
            correlation_id=None,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_3,
                device="firewall",
                event="port_scan",
                scenario_name=scenario_name,
                correlation_id=None,
            )
        )

        t += timedelta(seconds=1)

        line_4 = make_firewall_log(
            DEVICE_HOSTS["firewall"],
            "deny_traffic",
            True,
            t,
            src_ip=rogue_ip,
            dst_ip=fw_dst_ip,
            correlation_id=None,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_4,
                device="firewall",
                event="deny_traffic",
                scenario_name=scenario_name,
                correlation_id=None,
            )
        )

        t += timedelta(seconds=1)

        line_5 = make_switch_log(
            format_syslog_ts(t),
            DEVICE_HOSTS["switch2"],
            "stp_block",
            True,
            port=rootguard_port,
            bpdu_sender_mac=superior_bpdu_bridge,
            vlan=rootguard_vlan,
            correlation_id=None,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_5,
                device="switch2",
                event="stp_block",
                scenario_name=scenario_name,
                correlation_id=None,
            )
        )

        t += timedelta(seconds=1)

        line_6 = make_router_log(
            format_syslog_ts(t),
            DEVICE_HOSTS["router"],
            "cpu_high",
            True,
            correlation_id=None,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_6,
                device="router",
                event="cpu_high",
                scenario_name=scenario_name,
                correlation_id=None,
            )
        )

    elif scenario == "uplink_flap":

        corr_id = f"SCEN-B-{ts_tag}-{scenario_seq}"

        sw_dev = ASSUMED_UPLINK_TOPOLOGY["switch_device"]
        sw_host = DEVICE_HOSTS[sw_dev]
        sw_vlan = _resolve_switch_vlan(sw_host, None)
        rtr_host = DEVICE_HOSTS[ASSUMED_UPLINK_TOPOLOGY["router_device"]]
        sw_uplink = ASSUMED_UPLINK_TOPOLOGY["switch_uplink_port"]
        rtr_iface = ASSUMED_UPLINK_TOPOLOGY["router_interface"]
        ospf_nbr = ASSUMED_UPLINK_TOPOLOGY["ospf_neighbor"]

        line_1 = make_switch_log(
            format_syslog_ts(t),
            sw_host,
            "if_updown",
            True,
            port=sw_uplink,
            vlan=sw_vlan,
            state="down",
            correlation_id=corr_id,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_1,
                device=sw_dev,
                event="if_updown",
                scenario_name=scenario_name,
                correlation_id=corr_id,
            )
        )

        t += timedelta(seconds=1)

        line_2 = make_router_log(
            format_syslog_ts(t),
            rtr_host,
            "if_updown",
            True,
            iface=rtr_iface,
            state="down",
            correlation_id=corr_id,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_2,
                device="router",
                event="if_updown",
                scenario_name=scenario_name,
                correlation_id=corr_id,
            )
        )

        t += timedelta(seconds=1)

        line_3 = make_router_log(
            format_syslog_ts(t),
            rtr_host,
            "ospf_adj",
            True,
            iface=rtr_iface,
            neighbor=ospf_nbr,
            ospf_old="FULL",
            ospf_new="DOWN",
            ospf_reason="Neighbor Down: Interface down or detached",
            correlation_id=corr_id,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_3,
                device="router",
                event="ospf_adj",
                scenario_name=scenario_name,
                correlation_id=corr_id,
            )
        )

        t += timedelta(seconds=3)

        line_4 = make_switch_log(
            format_syslog_ts(t),
            sw_host,
            "if_updown",
            False,
            port=sw_uplink,
            vlan=sw_vlan,
            state="up",
            correlation_id=corr_id,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_4,
                device=sw_dev,
                event="if_updown",
                scenario_name=scenario_name,
                correlation_id=corr_id,
            )
        )

        t += timedelta(seconds=1)

        line_5 = make_router_log(
            format_syslog_ts(t),
            rtr_host,
            "if_updown",
            False,
            iface=rtr_iface,
            state="up",
            correlation_id=corr_id,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_5,
                device="router",
                event="if_updown",
                scenario_name=scenario_name,
                correlation_id=corr_id,
            )
        )

        t += timedelta(seconds=2)

        line_6 = make_router_log(
            format_syslog_ts(t),
            rtr_host,
            "ospf_adj",
            False,
            iface=rtr_iface,
            neighbor=ospf_nbr,
            ospf_old="DOWN",
            ospf_new="FULL",
            ospf_reason=ROUTER_ADJACENCY_FORMED,
            correlation_id=corr_id,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_6,
                device="router",
                event="ospf_adj",
                scenario_name=scenario_name,
                correlation_id=corr_id,
            )
        )

    elif scenario == "unauthorized_inter_vlan_access":

        corr_id = f"SCEN-C-{ts_tag}-{scenario_seq}"
        attempt_id = "ATTEMPT-001"

        topo = ASSUMED_INTER_VLAN_TOPOLOGY
        src_ip = topo["src_ip"]
        src_mac = topo["src_mac"]
        src_host = DEVICE_HOSTS[topo["src_switch"]]
        src_port = topo["src_port"]
        src_vlan = topo["src_vlan"]

        dst_ip = topo["dst_ip"]
        dst_vlan = topo["dst_vlan"]
        dst_host = DEVICE_HOSTS[topo["dst_switch"]]
        server_interface = topo["server_interface"]
        server_mac = topo["server_mac"]
        router_acl = topo["router_acl"]
        proto_str = topo["proto"]
        proto_num = topo["proto_num"]

        # Primary Scenario C event: Layer 3 Router ACL Deny on inter-VLAN TCP/445
        line_primary = make_router_log(
            format_syslog_ts(t),
            DEVICE_HOSTS["router"],
            "acl_deny",
            True,
            acl_name=router_acl,
            src_ip=src_ip,
            dst_ip=dst_ip,
            proto=proto_str,
            dst_port=topo["router_dport"],
            correlation_id=corr_id,
            attempt_id=attempt_id,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_primary,
                device="router",
                event="acl_deny",
                scenario_name=scenario_name,
                correlation_id=corr_id,
                attempt_id=attempt_id,
            )
        )

        t += timedelta(seconds=1)

        # DAI Drop on SW-ACC-01 is kept independent (correlation_id=None)
        # unless an explicit correlation basis exists; not causal of Router ACL Deny.
        line_dai = make_switch_log(
            format_syslog_ts(t),
            src_host,
            "dai_drop",
            True,
            port=src_port,
            source_mac=src_mac,
            source_ip=src_ip,
            vlan=src_vlan,
            correlation_id=None,
            attempt_id=None,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_dai,
                device="switch1",
                event="dai_drop",
                scenario_name=scenario_name,
                correlation_id=None,
                attempt_id=None,
            )
        )

        t += timedelta(seconds=1)

        # Firewall is not assumed inline on inter-VLAN path; emitted independently
        line_fw = make_firewall_log(
            DEVICE_HOSTS["firewall"],
            "deny_traffic",
            True,
            t,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=topo["firewall_dport"],
            proto=proto_num,
            service="RDP",
            correlation_id=None,
            attempt_id=None,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_fw,
                device="firewall",
                event="deny_traffic",
                scenario_name=scenario_name,
                correlation_id=None,
                attempt_id=None,
            )
        )

        t += timedelta(seconds=1)

        # Layer 2 MAC learning on SW-ACC-02; independent & not proof of server access
        line_mac = make_switch_log(
            format_syslog_ts(t),
            dst_host,
            "mac_learning",
            False,
            port=server_interface,
            vlan=dst_vlan,
            learned_mac=server_mac,
            correlation_id=None,
            attempt_id=None,
        )
        records.append(
            LogRecord(
                timestamp=t,
                syslog_line=line_mac,
                device="switch2",
                event="mac_learning",
                scenario_name=scenario_name,
                correlation_id=None,
                attempt_id=None,
            )
        )

    return records


# ============================================================
# 10. MAIN LOG GENERATION ENGINE
# ============================================================

def generate_enterprise_log_records(
    start_dt,
    duration_sec=120.0,
    forced_device=None,
    forced_event=None,
    forced_interval=None,
    include_incidents=True,
):

    validate_device_event(
        forced_device,
        forced_event,
    )

    validate_positive_finite_number(duration_sec, field_name="duration_sec")

    validate_interval_range(forced_interval)

    records = []

    end_dt = start_dt + timedelta(
        seconds=duration_sec
    )

    current_dt = start_dt

    devices = [
        "firewall",
        "router",
        "switch1",
        "switch2",
    ]

    device_weights = [
        0.55,
        0.15,
        0.15,
        0.15,
    ]

    burst_left = 0
    burst_device = "firewall"

    while current_dt < end_dt:

        if forced_device:

            device = forced_device

        elif forced_event:

            candidates = [
                d
                for d, events in DEVICE_EVENTS.items()
                if forced_event in events
            ]

            weights = [
                device_weights[devices.index(d)]
                for d in candidates
            ]

            device = random.choices(
                candidates,
                weights=weights,
                k=1,
            )[0]

        else:

            if (
                burst_left == 0
                and random.random() < 0.08
            ):

                burst_left = random.randint(6, 15)

                burst_device = random.choices(
                    devices,
                    weights=[0.60, 0.10, 0.15, 0.15],
                    k=1,
                )[0]

            device = (
                burst_device
                if burst_left > 0
                else random.choices(
                    devices,
                    weights=device_weights,
                    k=1,
                )[0]
            )

        dev_cfg = LOG_PROFILE[device]

        if forced_event:

            event = forced_event

            is_burst = True

            low, high = (
                forced_interval
                if forced_interval
                else (0.1, 0.5)
            )

        else:

            groups = list(dev_cfg)

            group = random.choices(
                groups,
                weights=[
                    dev_cfg[g]["weight"]
                    for g in groups
                ],
                k=1,
            )[0]

            group_cfg = dev_cfg[group]

            event = random.choices(
                group_cfg["events"],
                weights=group_cfg["event_weights"],
                k=1,
            )[0]

            is_burst = (
                group == "high_freq"
                or burst_left > 0
            )

            low, high = (
                forced_interval
                if forced_interval
                else group_cfg["interval_range"]
            )

        if (
            burst_left > 0
            and not forced_device
            and not forced_event
        ):
            burst_left -= 1

        if forced_interval is not None:
            # Respect explicit user-supplied interval [MIN, MAX] directly.
            step = random.uniform(low, high)
        else:
            step = max(
                0.05,
                random.uniform(low, high)
                / time_factor(current_dt.hour),
            )

        if (
            current_dt + timedelta(seconds=step)
            > end_dt
        ):
            break

        log_line = render_log(
            device,
            format_syslog_ts(current_dt),
            event,
            is_burst,
            current_dt,
        )

        records.append(
            LogRecord(
                timestamp=current_dt,
                syslog_line=log_line,
                device=device,
                event=event,
                scenario_name="none",
                correlation_id=None,
                attempt_id=None,
            )
        )

        current_dt += timedelta(
            seconds=step
        )

    if (
        include_incidents
        and duration_sec >= 15
        and forced_device is None
        and forced_event is None
    ):

        max_offset = max(0.0, duration_sec - 10.0)

        if duration_sec < 30:
            chosen_scenarios = ["unauthorized_inter_vlan_access"]
        elif duration_sec < 60:
            chosen_scenarios = [
                "uplink_flap",
                "unauthorized_inter_vlan_access",
            ]
        else:
            chosen_scenarios = [
                "rogue_host_scan",
                "uplink_flap",
                "unauthorized_inter_vlan_access",
            ]

        for idx, scen_name in enumerate(chosen_scenarios, start=1):
            offset = (
                random.uniform(2.0, max_offset)
                if max_offset > 2.0
                else 0.0
            )

            incident_start = start_dt + timedelta(seconds=offset)

            records.extend(
                build_correlated_scenario(
                    scen_name,
                    incident_start,
                    scenario_seq=idx,
                )
            )

    records.sort(
        key=lambda item: item.timestamp
    )

    return records


def generate_enterprise_logs(
    start_dt,
    duration_sec=120.0,
    forced_device=None,
    forced_event=None,
    forced_interval=None,
    include_incidents=True,
):
    records = generate_enterprise_log_records(
        start_dt=start_dt,
        duration_sec=duration_sec,
        forced_device=forced_device,
        forced_event=forced_event,
        forced_interval=forced_interval,
        include_incidents=include_incidents,
    )
    return [rec.syslog_line for rec in records]


# ============================================================
# 11. STATISTICS & CLASSIFICATION HELPERS
# ============================================================

def classify_log_line(line):
    scenario_tag = "none"
    m_corr = re.search(r'corr_id="?SCEN-([ABC])-', line)
    if m_corr:
        scenario_tag = f"scenario_{m_corr.group(1).lower()}"

    m_devname = re.search(r'devname="([^"]+)"', line)
    if m_devname:
        host = m_devname.group(1)
        device_key = HOST_TO_DEVICE.get(host, "unknown")
        m_logid = re.search(r'logid="([^"]+)"', line)
        logid_to_event = {
            "SIM000000001": "allow_traffic",
            "SIM000000002": "deny_traffic",
            "SIM000000003": "port_scan",
            "SIM000000004": "dos",
            "SIM000000005": "vpn_login",
            "SIM000000006": "ha_failover",
        }
        event_name = logid_to_event.get(m_logid.group(1), "unknown") if m_logid else "unknown"
        return device_key, event_name, scenario_tag

    m_cisco = re.match(r"^<\d+>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+%([^:]+):", line)
    if m_cisco:
        host = m_cisco.group(1)
        mnemonic = m_cisco.group(2)
        device_key = HOST_TO_DEVICE.get(host, "unknown")
        mnemonic_to_event = {
            "PKT_INFRA-LINK-3-UPDOWN": "if_updown",
            "ROUTING-OSPF-5-ADJCHG": "ospf_adj",
            "ACL-4-SIM_ACL_DENY": "acl_deny",
            "IP-DHCP-6-LEASE": "dhcp_assign",
            "SYS-5-CONFIG_I": "cfg_change",
            "SYS-4-CPUHOG": "cpu_high",
            "LINK-3-UPDOWN": "if_updown",
            "PM-4-ERR_DISABLE": "err_disable",
            "PORT_SECURITY-2-PSECURE_VIOLATION": "psecure_violation",
            "SPANTREE-2-ROOTGUARD_BLOCK": "stp_block",
            "SW_MATM-6-SIM_MAC_LEARNED": "mac_learning",
            "SW_DAI-4-DHCP_SNOOPING_DENY": "dai_drop",
            "SW_L2-6-SIM_SERVER_PORT_OBS": "server_port_observation",
        }
        event_name = mnemonic_to_event.get(mnemonic, "unknown")
        return device_key, event_name, scenario_tag

    return "unknown", "unknown", scenario_tag


def _has_correlation_id(line):
    return bool(re.search(r'(?:\bcorr_id=|corr_id=")', line))


def compute_log_statistics(records_or_lines):
    """Count records or rendered lines; LogRecord retains full scenario metadata."""
    if isinstance(records_or_lines, (LogRecord, str, bytes)):
        items = [records_or_lines]
    else:
        items = list(records_or_lines)

    by_device = Counter(dict.fromkeys(DEVICE_HOSTS, 0))
    by_event = Counter()
    by_scenario = Counter({
        "scenario_a": 0,
        "scenario_b": 0,
        "scenario_c": 0,
        "none": 0,
    })
    correlated_count = 0
    independent_count = 0

    for item in items:
        if isinstance(item, LogRecord):
            dev_key, ev_name = item.device, item.event
            scen_tag = item.scenario_name
            has_corr = bool(item.correlation_id)
        else:
            line = item.decode("utf-8", errors="replace") if isinstance(item, bytes) else str(item)
            dev_key, ev_name, scen_tag = classify_log_line(line)
            has_corr = _has_correlation_id(line)

        by_device[dev_key] += 1
        by_event[ev_name] += 1
        by_scenario[scen_tag] += 1
        if has_corr:
            correlated_count += 1
        else:
            independent_count += 1

    return {
        "total": len(items),
        "by_device": dict(by_device),
        "by_event": dict(sorted(by_event.items())),
        "by_scenario": dict(by_scenario),
        "correlated": correlated_count,
        "independent": independent_count,
    }


def print_statistics_summary(stats, udp_sent=0, udp_errors=0, args=None):
    print("\n========== GENERATOR SUMMARY ==========")
    print(f"Total logs          : {stats['total']}")
    print(f"Correlated logs     : {stats.get('correlated', 0)}")
    print(f"Independent logs    : {stats.get('independent', 0)}")
    print(f"UDP socket sent     : {udp_sent}")
    print(f"UDP socket errors   : {udp_errors}")

    if args is not None:
        if args.device:
            print(f"Device filter       : {args.device}")
        if args.event:
            print(f"Event filter        : {args.event}")
        if args.no_incidents:
            print("Incidents mode      : disabled (--no-incidents)")

    print("\n--- Logs by Device ---")
    for dev_key in ("firewall", "router", "switch1", "switch2"):
        host = DEVICE_HOSTS[dev_key]
        print(f"  {dev_key:8s} ({host:11s}): {stats['by_device'].get(dev_key, 0)}")
    if stats["by_device"].get("unknown", 0) > 0:
        print(f"  {'unknown':20s}: {stats['by_device']['unknown']}")

    print("\n--- Logs by Event ---")
    if stats["by_event"]:
        for ev_name, cnt in stats["by_event"].items():
            print(f"  {ev_name:24s}: {cnt}")
    else:
        print("  (none)")

    print("\n--- Logs by Scenario (internal metadata) ---")
    print(f"  scenario_a (rogue_host_scan)             : {stats['by_scenario'].get('scenario_a', 0)}")
    print(f"  scenario_b (uplink_flap)                 : {stats['by_scenario'].get('scenario_b', 0)}")
    print(f"  scenario_c (unauthorized_inter_vlan_acc) : {stats['by_scenario'].get('scenario_c', 0)}")
    print(f"  none (independent / non-scenario logs)   : {stats['by_scenario'].get('none', 0)}")
    print("=======================================")


# ============================================================
# 12. UDP SENDER
# ============================================================

def send_udp_logs(lines, host, port):

    validate_ipv4_address(host, field_name="udp_host")
    validate_udp_port(port)

    sent = 0
    errors = 0

    print("\n========== UDP SENDING ==========")

    print(
        f"Destination: {host}:{port}"
    )

    try:

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM,
        ) as sock:

            for line in lines:

                try:

                    data = line.encode("utf-8")

                    sock.sendto(
                        data,
                        (host, port),
                    )

                    sent += 1

                except OSError as error:

                    errors += 1

                    print(
                        f"[UDP ERROR] {error}"
                    )

    except OSError as error:

        print(
            f"[SOCKET ERROR] {error}"
        )

        errors += len(lines)

    print("\n========== UDP SUMMARY ==========")

    print(
        f"Generated logs         : {len(lines)}"
    )

    print(
        f"UDP socket sent        : {sent}"
    )

    print(
        f"UDP socket send errors : {errors}"
    )

    print(
        f"Destination            : {host}:{port}"
    )

    print(
        "Note                   : Socket sendto() only indicates local datagram transmission, not Logstash ingestion."
    )

    print("=================================")

    return sent, errors


# ============================================================
# 13. COMMAND LINE INTERFACE
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "Enterprise Syslog Generator VER1.9 "
            "(Cisco Router + Switch + FortiGate)"
        )
    )

    parser.add_argument(
        "--start",
        default=None,
        help="Moc bat dau: YYYY-MM-DD HH:MM:SS (mac dinh: thoi diem hien tai)",
    )

    parser.add_argument(
        "--duration",
        type=float,
        default=60.0,
        help="Thoi luong mo phong (giay)",
    )

    parser.add_argument(
        "--device",
        choices=[
            "firewall",
            "router",
            "switch1",
            "switch2",
        ],
        default=None,
        help="Chi sinh log cho mot thiet bi",
    )

    parser.add_argument(
        "--event",
        default=None,
        help="Ep mot loai su kien",
    )

    parser.add_argument(
        "--interval",
        nargs=2,
        type=float,
        metavar=("MIN", "MAX"),
        help="Khoang cach giua cac log (giay)",
    )

    parser.add_argument(
        "--out",
        default=None,
        help="File .log dau ra",
    )

    parser.add_argument(
        "--udp-host",
        default=None,
        help="Dia chi IPv4 cua Syslog server",
    )

    parser.add_argument(
        "--udp-port",
        type=int,
        default=5514,
        help="Cong UDP cua Syslog server (1-65535)",
    )

    parser.add_argument(
        "--no-incidents",
        action="store_true",
        help="Tat cac kich ban su co lien ket",
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Seed de tai lap ket qua sinh log",
    )

    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    try:

        validate_device_event(
            args.device,
            args.event,
        )

        validate_positive_finite_number(args.duration, field_name="--duration")

        validate_udp_port(args.udp_port)

        if args.udp_host is not None:
            if not args.udp_host.strip():
                raise ValueError(
                    "--udp-host khong duoc rong"
                )
            validate_ipv4_address(args.udp_host, field_name="--udp-host")

        if args.start is None:
            start_dt = datetime.now(LOCAL_TZ).replace(tzinfo=None)
        else:
            if not args.start.strip():
                raise ValueError("--start khong duoc rong")
            start_dt = datetime.strptime(
                args.start,
                "%Y-%m-%d %H:%M:%S",
            )

        interval = (
            tuple(args.interval)
            if args.interval
            else None
        )

        validate_interval_range(interval)

        records = generate_enterprise_log_records(
            start_dt=start_dt,
            duration_sec=args.duration,
            forced_device=args.device,
            forced_event=args.event,
            forced_interval=interval,
            include_incidents=(
                not args.no_incidents
            ),
        )

    except ValueError as exc:

        parser.error(
            str(exc)
        )

    lines = [rec.syslog_line for rec in records]

    if args.out:

        output_path = Path(args.out)

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            output_path.write_text(
                "\\n".join(lines) + "\\n" if lines else "",
                encoding="utf-8",
            )
        except OSError as exc:
            parser.error(f"Khong the ghi file '{output_path}': {exc}")

        print(
            f"Da ghi {len(lines)} dong log vao {output_path}"
        )

    udp_sent = 0
    udp_errors = 0

    if args.udp_host:

        udp_sent, udp_errors = send_udp_logs(
            lines,
            args.udp_host,
            args.udp_port,
        )

    if not args.out and not args.udp_host:

        for line in lines:
            print(line)

    stats = compute_log_statistics(records)
    print_statistics_summary(
        stats,
        udp_sent=udp_sent,
        udp_errors=udp_errors,
        args=args,
    )


# ============================================================
# 14. ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()