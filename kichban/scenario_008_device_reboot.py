from syslog_formatter import SyslogFormatter
from scenario_003_fw_rt_link_down import build_fortigate_syslog


def run_scenario(topology, clock, generator, sender, mode="instant"):
    """SC-008: Mo phong RT reboot va cac link ket noi bi gian doan.

    Luu y:
    - Log PLATFORM-INVMGR-6-NODE_STATE_CHANGE co mau trong tai lieu Cisco IOS XR.
    - PID/process header dua theo vi du tai lieu, khong phai PID duoc doc tu thiet bi.
    - Thoi gian reboot 180 giay va do tre phuc hoi 5 giay la gia dinh mo phong.
    - Link down/up tren SW va FW la cac su kien quan sat duoc mo phong.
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

    # Cac moc thoi gian la gia dinh cua kich ban, khong phai timer cua hang.
    events = [
        {"offset": 0.0, "device": "RT", "kind": "REBOOT_START", "description": "RT bat dau qua trinh reload (su kien mo phong)"},
        {"offset": 0.2, "device": "RT", "kind": "REBOOT_PROGRESS", "description": "RT dang khoi dong lai (su kien mo phong)"},
        {"offset": 1.0, "device": "SW1", "kind": "INTERFACE", "event_type": "LINK", "interface": sw1["interfaces"]["to_rt"], "state": "down", "description": "SW1 phat hien mat physical link den RT"},
        {"offset": 1.2, "device": "SW1", "kind": "INTERFACE", "event_type": "LINEPROTO", "interface": sw1["interfaces"]["to_rt"], "state": "down", "description": "SW1 line protocol chuyen Down"},
        {"offset": 1.5, "device": "SW2", "kind": "INTERFACE", "event_type": "LINK", "interface": sw2["interfaces"]["to_rt"], "state": "down", "description": "SW2 phat hien mat physical link den RT"},
        {"offset": 1.7, "device": "SW2", "kind": "INTERFACE", "event_type": "LINEPROTO", "interface": sw2["interfaces"]["to_rt"], "state": "down", "description": "SW2 line protocol chuyen Down"},
        {"offset": 2.0, "device": "FW", "kind": "FORTIGATE", "interface": fw["interfaces"]["to_rt"], "state": "down", "description": "FortiGate ghi nhan link den RT Down"},
        {"offset": 180.0, "device": "RT", "kind": "REBOOT_NODE_READY", "description": "Node tren RT tro lai trang thai IOS XR RUN"},
        {"offset": 185.0, "device": "SW1", "kind": "INTERFACE", "event_type": "LINK", "interface": sw1["interfaces"]["to_rt"], "state": "up", "description": "SW1 phat hien physical link duoc khoi phuc"},
        {"offset": 185.2, "device": "SW1", "kind": "INTERFACE", "event_type": "LINEPROTO", "interface": sw1["interfaces"]["to_rt"], "state": "up", "description": "SW1 line protocol chuyen Up"},
        {"offset": 185.5, "device": "SW2", "kind": "INTERFACE", "event_type": "LINK", "interface": sw2["interfaces"]["to_rt"], "state": "up", "description": "SW2 phat hien physical link duoc khoi phuc"},
        {"offset": 185.7, "device": "SW2", "kind": "INTERFACE", "event_type": "LINEPROTO", "interface": sw2["interfaces"]["to_rt"], "state": "up", "description": "SW2 line protocol chuyen Up"},
        {"offset": 186.0, "device": "FW", "kind": "FORTIGATE", "interface": fw["interfaces"]["to_rt"], "state": "up", "description": "FortiGate ghi nhan link den RT Up"},
    ]

    print(f"Thiet bi chinh: {rt['hostname']}")
    print("Thiet bi quan sat anh huong: SW1, SW2, FW")
    print(f"Tong so Syslog du kien: {len(events)}")
    print("Log bat dau reboot duoc danh dau la su kien mo phong SC-008")
    print("Thoi gian reboot va phuc hoi: gia dinh mo phong")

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

        if event["kind"] in ("REBOOT_START", "REBOOT_PROGRESS"):
            # Day la log su kien mo phong cua SC-008, khong gan ma syslog
            # gia mao nhu mot thong diep chinh thuc cua Cisco IOS XR.
            if event["kind"] == "REBOOT_START":
                message = "SC-008 SIMULATION: Router reload initiated"
            else:
                message = "SC-008 SIMULATION: Router is restarting"

            raw_syslog = formatter.format_message(
                device=rt,
                timestamp=timestamp,
                message=message,
                metadata={
                    "node_id": "RP/0/RSP0/CPU0",
                    "process_name": "syslog",
                    "process_id": 1,
                },
            )
        elif event["kind"] == "REBOOT_NODE_READY":
            # Mau message Cisco IOS XR: PLATFORM-INVMGR-6-NODE_STATE_CHANGE.
            # process_name va PID theo vi du tai lieu, khong khang dinh la gia tri thuc te.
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
            # FortiOS raw log duoc giu nguyen; chi them metadata dinh danh
            # ben ngoai raw message giong cac scenario FortiGate khac.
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
