from syslog_formatter import SyslogFormatter
from scenario_003_fw_rt_link_down import build_fortigate_syslog


def run_scenario(topology, clock, generator, sender, mode="instant"):
    """SC-008: Mo phong RT reboot va cac thiet bi lien ket phat hien mat ket noi.

    Cac moc thoi gian reboot/phuc hoi la gia dinh mo phong, khong phai timer
    duoc Cisco cong bo cho moi thiet bi. Log reload-start duoc danh dau ro la
    log tong hop cua scenario, khong gia mao message ID native cua Cisco.
    Log NODE_STATE_CHANGE la message IOS XR co mau trong tai lieu Cisco;
    no the hien mot node da vao IOS XR RUN, khong tu khang dinh toan bo
    chassis ASR 9000 da hoan tat reboot.
    """
    print("\n======================================")
    print("SC-008: RT DEVICE REBOOT")
    print("======================================")

    devices = {device["id"]: device for device in topology["devices"]}
    required = ("RT", "SW1", "SW2", "FW")
    missing = [device_id for device_id in required if device_id not in devices]
    if missing:
        raise ValueError(f"Thieu thiet bi trong topology: {', '.join(missing)}")

    rt = devices["RT"]
    sw1 = devices["SW1"]
    sw2 = devices["SW2"]
    fw = devices["FW"]
    formatter = SyslogFormatter()

    # Thoi diem chi la kich ban mo phong; cac thiet bi peer tu quan sat link.
    events = [
        {
            "offset": 0.0, "device": "RT", "kind": "REBOOT_START",
            "description": "RT ghi nhan yeu cau reload (log tong hop SC-008)"
        },
        {
            "offset": 1.0, "device": "SW1", "kind": "INTERFACE",
            "event_type": "LINK", "interface": sw1["interfaces"]["to_rt"],
            "state": "down",
            "description": "SW1 phat hien physical link den RT Down"
        },
        {
            "offset": 1.2, "device": "SW1", "kind": "INTERFACE",
            "event_type": "LINEPROTO", "interface": sw1["interfaces"]["to_rt"],
            "state": "down",
            "description": "SW1 line protocol chuyen Down"
        },
        {
            "offset": 1.5, "device": "SW2", "kind": "INTERFACE",
            "event_type": "LINK", "interface": sw2["interfaces"]["to_rt"],
            "state": "down",
            "description": "SW2 phat hien physical link den RT Down"
        },
        {
            "offset": 1.7, "device": "SW2", "kind": "INTERFACE",
            "event_type": "LINEPROTO", "interface": sw2["interfaces"]["to_rt"],
            "state": "down",
            "description": "SW2 line protocol chuyen Down"
        },
        {
            "offset": 2.0, "device": "FW", "kind": "FORTIGATE",
            "interface": fw["interfaces"]["to_rt"], "state": "down",
            "description": "FortiGate ghi nhan link den RT Down"
        },
        {
            "offset": 180.0, "device": "RT", "kind": "REBOOT_NODE_READY",
            "description": "RT ghi nhan node tro lai trang thai IOS XR RUN"
        },
        {
            "offset": 185.0, "device": "SW1", "kind": "INTERFACE",
            "event_type": "LINK", "interface": sw1["interfaces"]["to_rt"],
            "state": "up",
            "description": "SW1 phat hien physical link duoc khoi phuc"
        },
        {
            "offset": 185.2, "device": "SW1", "kind": "INTERFACE",
            "event_type": "LINEPROTO", "interface": sw1["interfaces"]["to_rt"],
            "state": "up",
            "description": "SW1 line protocol chuyen Up"
        },
        {
            "offset": 185.5, "device": "SW2", "kind": "INTERFACE",
            "event_type": "LINK", "interface": sw2["interfaces"]["to_rt"],
            "state": "up",
            "description": "SW2 phat hien physical link duoc khoi phuc"
        },
        {
            "offset": 185.7, "device": "SW2", "kind": "INTERFACE",
            "event_type": "LINEPROTO", "interface": sw2["interfaces"]["to_rt"],
            "state": "up",
            "description": "SW2 line protocol chuyen Up"
        },
        {
            "offset": 186.0, "device": "FW", "kind": "FORTIGATE",
            "interface": fw["interfaces"]["to_rt"], "state": "up",
            "description": "FortiGate ghi nhan link den RT Up"
        },
    ]

    print(f"Thiet bi chinh: {rt['hostname']}")
    print("Thiet bi quan sat anh huong: SW1, SW2, FW")
    print(f"Tong so Syslog du kien: {len(events)}")
    print("Khong phat Syslog tu RT trong khoang thoi gian reboot mo phong.")
    print("Thoi gian reboot 180 giay va do tre phuc hoi 5 giay la gia dinh mo phong.")

    previous_offset = 0.0

    for event in events:
        offset = event["offset"]
        if mode == "accelerated":
            delay = offset - previous_offset
            if delay > 0:
                clock.wait(delay)
        elif mode != "instant":
            raise ValueError("Mode phai la instant hoac accelerated")

        timestamp = clock.get_time_at(offset)
        device_id = event["device"]
        device = devices[device_id]

        if event["kind"] == "REBOOT_START":
            # Thong diep tong hop de mo ta lenh reload trong lab.
            # Khong xem day la message ID native cua IOS XR.
            message = "SC-008 SIMULATION: Operator requested router reload"
            raw_syslog = formatter.format_message(
                device=rt,
                timestamp=timestamp,
                message=message,
                metadata={
                    "node_id": "RP/0/RSP0/CPU0",
                    "process_name": "SC008",
                    "process_id": 8008,
                },
            )
        elif event["kind"] == "REBOOT_NODE_READY":
            # Cisco IOS XR co message ID nay cho su kien node vao IOS XR RUN.
            # Node trong body la node duoc bao cao; header la node gui log.
            message = (
                "%PLATFORM-INVMGR-6-NODE_STATE_CHANGE : "
                "Node: 0/1/CPU0, state: IOS XR RUN"
            )
            raw_syslog = formatter.format_message(
                device=rt,
                timestamp=timestamp,
                message=message,
                metadata={
                    "node_id": "RP/0/RSP0/CPU0",
                    "process_name": "invmgr",
                    "process_id": 194,
                },
            )
        elif event["kind"] == "FORTIGATE":
            raw_syslog = build_fortigate_syslog(
                device=fw,
                timestamp=timestamp,
                interface=event["interface"],
                status=event["state"],
            )
            raw_syslog = formatter.add_device_metadata(fw, raw_syslog)
        else:
            message = generator.generate_message(
                device_id=device_id,
                event_type=event["event_type"],
                interface=event["interface"],
                state=event["state"],
            )
            raw_syslog = formatter.format_message(
                device=device,
                timestamp=timestamp,
                message=message,
            )

        print(f"\n[SC-008] {timestamp} | {device_id} | {event['description']}")
        sender.send(raw_syslog)
        previous_offset = offset

    print("\n======================================")
    print("SC-008 HOAN TAT")
    print("Tong so Syslog da gui:", len(events))
    print("======================================")
