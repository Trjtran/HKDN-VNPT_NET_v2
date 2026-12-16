"""SC-026: Layer 2 loop va cac su co mang doc lap xay ra dong thoi.

Toan bo dia chi IP, nguong, bo dem va thoi gian trong kich ban la du lieu lab
mo phong. Kich ban gia dinh co mot Access Layer phia sau SW1; phan topology
Access Layer nay khong duoc khai bao thanh thiet bi rieng trong topology.json.

Cac log SC-026 duoc tao rieng, khong goi lai ham tao log cua SC-001-SC-025.
"""

from datetime import datetime
from syslog_formatter import SyslogFormatter


def _build_sw1_event(event_code, details):
    """Tao thong diep IOS XE rieng cho cac moc su co tren SW1."""
    return f"SC-026 SIMULATION: {event_code} - {details}"


def _build_rt_event(event_code, details):
    """Tao thong diep IOS XR rieng cho cac moc anh huong tren RT."""
    return f"SC-026 SIMULATION: {event_code} - {details}"


def _build_sw2_event(attempt, source_ip, username):
    """Tao log bao mat doc lap tren SW2, khong thuc hien ket noi SSH that."""
    return (
        "SC-026 SIMULATION: SSH authentication rejected; "
        f"attempt={attempt}; user={username}; source={source_ip}; "
        "reason=invalid_credentials"
    )


def _build_fw_event(timestamp, sequence):
    """Tao FortiOS traffic-deny raw record doc lap cho kich ban SC-026."""
    epoch = int(timestamp.timestamp())
    source_ports = (53140, 53142, 53144, 53146)
    destinations = (
        ("198.51.100.80", 443, "HTTPS"),
        ("198.51.100.81", 8443, "TCP_8443"),
        ("198.51.100.82", 22, "SSH"),
        ("198.51.100.83", 3389, "RDP"),
    )
    dst_ip, dst_port, service = destinations[sequence - 1]
    src_port = source_ports[sequence - 1]

    return (
        f'date={timestamp.strftime("%Y-%m-%d")} '
        f'time={timestamp.strftime("%H:%M:%S")} '
        'logid="0000000013" '
        'type="traffic" subtype="forward" level="notice" '
        f'eventtime={epoch} '
        f'srcip=192.0.2.150 srcport={src_port} '
        'srcintf="port1" srcintfrole="lan" '
        f'dstip={dst_ip} dstport={dst_port} '
        'dstintf="port2" dstintfrole="wan" '
        f'sessionid={260000 + sequence} proto=6 '
        'action="deny" policyid=26 policytype="policy" '
        f'service="{service}" duration=0 '
        'sentbyte=0 rcvdbyte=0 sentpkt=0 rcvdpkt=0 '
        'msg="SC-026 simulated policy deny"'
    )


def _create_event_timeline(sw1, rt, sw2, fw):
    """Lap timeline 28 su kien, sap xep theo offset tang dan."""
    events = [
        # Su co chinh: loop trong Access Layer phia sau SW1.
        (0, "SW1", "loop_signature",
         _build_sw1_event(
             "ACCESS_SEGMENT_ANOMALY",
             "abnormal Layer-2 frame recirculation detected in simulated access segment"
         )),
        (5, "SW1", "broadcast_rise",
         _build_sw1_event(
             "BROADCAST_RATE_HIGH",
             "broadcast rate crossed the simulated warning threshold"
         )),
        (10, "SW1", "mac_instability",
         "%SW_MATM-4-MACFLAP_NOTIF: "
         "Host 00aa.0260.0001 in vlan 260 is flapping between "
         "simulated access interfaces Gi1/0/21 and Gi1/0/22"
         ),
        (15, "RT", "uplink_drops",
         _build_rt_event(
             "UPLINK_INPUT_DROPS",
             "input drop counter increased on TenGigE0/0/0/1 toward SW1"
         )),
        # Su co doc lap tren SW2.
        (20, "SW2", "ssh_failure_1", None),
        (30, "FW", "traffic_deny_1", None),
        (40, "SW1", "cpu_high",
         "%SYS-1-CPURISINGTHRESHOLD: "
         "SC-026 simulated CPU utilization reached 88 percent during "
         "the Layer-2 storm"
         ),
        (50, "RT", "uplink_drops_repeat",
         _build_rt_event(
             "UPLINK_QUEUE_PRESSURE",
             "egress queue pressure and input drops persist on TenGigE0/0/0/1"
         )),
        (60, "SW2", "ssh_failure_2", None),
        (75, "FW", "traffic_deny_2", None),
        (85, "SW2", "ssh_failure_3", None),
        (90, "SW1", "storm_persists",
         _build_sw1_event(
             "BROADCAST_STORM_PERSISTS",
             "broadcast and multicast counters remain above simulated thresholds"
         )),
        (100, "SW2", "ssh_failure_4", None),
        (105, "RT", "branch_packet_loss",
         _build_rt_event(
             "BRANCH_TRAFFIC_DEGRADATION",
             "packet loss observed for traffic arriving from the SW1-facing link"
         )),
        (110, "FW", "traffic_deny_3", None),
        (120, "SW2", "ssh_failure_5", None),
        # Xu ly loop; khong mo phong link down.
        (135, "SW1", "mitigation_start",
         _build_sw1_event(
             "MITIGATION_STARTED",
             "operator investigation started for the simulated Layer-2 loop"
         )),
        (150, "SW1", "loop_isolated",
         _build_sw1_event(
             "LOOP_PATH_ISOLATED",
             "simulated offending access path isolated; no physical uplink shutdown"
         )),
        (165, "SW1", "broadcast_falls",
         _build_sw1_event(
             "BROADCAST_RATE_RECOVERING",
             "broadcast rate is falling after isolation of the loop path"
         )),
        (180, "RT", "drops_stabilize",
         _build_rt_event(
             "UPLINK_DROPS_STABILIZED",
             "new input drops have stopped increasing on TenGigE0/0/0/1"
         )),
        (180, "SW1", "cpu_recovers",
         _build_sw1_event(
             "CPU_RECOVERING",
             "simulated CPU utilization returned below the warning threshold"
         )),
        (210, "SW1", "mac_stable",
         _build_sw1_event(
             "MAC_LEARNING_STABLE",
             "no further MAC movement observed on the simulated access segment"
         )),
        (240, "RT", "traffic_normal",
         _build_rt_event(
             "UPLINK_TRAFFIC_NORMAL",
             "traffic and drop counters on TenGigE0/0/0/1 returned to normal range"
         )),
        (270, "FW", "traffic_deny_4", None),
        (285, "RT", "monitoring_clear",
         _build_rt_event(
             "BRANCH_MONITORING_CLEAR",
             "SW1-facing branch monitoring returned to its normal simulated state"
         )),
        (300, "SW1", "incident_resolved",
         _build_sw1_event(
             "INCIDENT_RESOLVED",
             "Layer-2 loop simulation ended; broadcast rate and CPU are normal"
         )),
    ]

    # Them doi tuong thiet bi vao tung su kien de gui dung profile OS.
    device_map = {"SW1": sw1, "RT": rt, "SW2": sw2, "FW": fw}
    return [
        {
            "offset": offset,
            "device": device_map[device_id],
            "device_id": device_id,
            "kind": kind,
            "message": message,
        }
        for offset, device_id, kind, message in events
    ]


def run_scenario(topology, clock, generator, sender, mode="accelerated"):
    """Chay SC-026 voi timeline 300 giay; ho tro instant va accelerated."""
    if mode not in ("instant", "accelerated"):
        raise ValueError("Mode phai la instant hoac accelerated")

    devices = {device["id"]: device for device in topology["devices"]}
    required = ("SW1", "RT", "SW2", "FW")
    missing = [device_id for device_id in required if device_id not in devices]
    if missing:
        raise ValueError(
            "Topology thieu thiet bi cho SC-026: " + ", ".join(missing)
        )

    sw1, rt, sw2, fw = (devices[key] for key in required)
    if sw1.get("os") != "IOS XE" or sw2.get("os") != "IOS XE":
        raise ValueError("SC-026 yeu cau SW1 va SW2 su dung IOS XE")
    if rt.get("os") != "IOS XR" or fw.get("os") != "FortiOS":
        raise ValueError("SC-026 yeu cau RT dung IOS XR va FW dung FortiOS")

    formatter = SyslogFormatter()
    events = _create_event_timeline(sw1, rt, sw2, fw)
    previous_offset = 0
    fw_sequence = 0
    sw2_attempt = 0

    print("\n==============================================")
    print("SC-026: LAYER 2 LOOP & OVERLAPPING INCIDENTS")
    print("==============================================")
    print("Thiet bi chinh:", sw1["hostname"])
    print("Gia dinh mo phong: Access Layer phia sau SW1 co Layer-2 loop")
    print("Su co doc lap: SSH authentication failures tren SW2")
    print("Su co doc lap: traffic denied tren FortiGate")
    print("Tong so su kien:", len(events))
    print("Thoi luong timeline: 300 giay mo phong")
    print("----------------------------------------------")

    for event in events:
        offset = event["offset"]
        delay = offset - previous_offset

        if mode == "accelerated" and delay > 0:
            clock.wait(delay)

        timestamp = clock.get_time_at(offset)
        device = event["device"]
        kind = event["kind"]
        message = event["message"]

        if kind.startswith("ssh_failure"):
            sw2_attempt += 1
            message = _build_sw2_event(
                attempt=sw2_attempt,
                source_ip="192.0.2.160",
                username="netadmin"
            )
        elif kind.startswith("traffic_deny"):
            fw_sequence += 1
            message = _build_fw_event(timestamp, fw_sequence)

        if device["os"] == "FortiOS":
            syslog_message = formatter.add_device_metadata(device, message)
        else:
            syslog_message = formatter.format_message(
                device=device,
                timestamp=timestamp,
                message=message,
                metadata={
                    "process_name": "SC026",
                    "process_id": 26026,
                }
            )

        print(
            f"\n[{timestamp}] [SC-026] {event['device_id']} "
            f"| +{offset:03d}s | {kind}"
        )
        sender.send(syslog_message)
        previous_offset = offset

    print("\n==============================================")
    print("SC-026 COMPLETED")
    print("Tong so Syslog da gui:", len(events))
    print("SW1: Layer-2 loop da duoc co lap va khoi phuc")
    print("SW2: 5 su kien SSH authentication rejected (doc lap)")
    print("FW: 4 su kien traffic denied (doc lap)")
    print("==============================================")
