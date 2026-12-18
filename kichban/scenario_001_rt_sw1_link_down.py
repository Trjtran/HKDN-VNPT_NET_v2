from syslog_formatter import SyslogFormatter

def build_syslog(device_id, device, timestamp, message):
    """
    Ham tuong thich voi cac kich ban cu dang import build_syslog.
    Su dung SyslogFormatter chung.
    """

    formatter = SyslogFormatter()

    metadata = {}

    if device["os"] == "IOS XR":
        metadata = {
            "node_id": "RP/0/RSP0/CPU0",
            "process_name": "ifmgr",
            "process_id": 397
        }

    return formatter.format_message(
        device=device,
        timestamp=timestamp,
        message=message,
        metadata=metadata
    )


def run_scenario(topology, clock, generator, sender, mode="instant"):
    """SC-001: Mat ket noi vat ly giua RT va SW1, sau do khoi phuc."""

    print("\n======================================")
    print("SC-001: RT - SW1 PHYSICAL LINK FAILURE")
    print("======================================")

    devices = {device["id"]: device for device in topology["devices"]}
    rt = devices["RT"]
    sw1 = devices["SW1"]

    events = [
        {"offset": 0.000, "device": "RT", "event_type": "LINK", "interface": rt["interfaces"]["to_sw1"], "state": "Down"},
        {"offset": 0.001, "device": "RT", "event_type": "LINEPROTO", "interface": rt["interfaces"]["to_sw1"], "state": "Down"},
        {"offset": 0.100, "device": "SW1", "event_type": "LINK", "interface": sw1["interfaces"]["to_rt"], "state": "down"},
        {"offset": 0.101, "device": "SW1", "event_type": "LINEPROTO", "interface": sw1["interfaces"]["to_rt"], "state": "down"},
        {"offset": 300.000, "device": "RT", "event_type": "LINK", "interface": rt["interfaces"]["to_sw1"], "state": "Up"},
        {"offset": 300.001, "device": "RT", "event_type": "LINEPROTO", "interface": rt["interfaces"]["to_sw1"], "state": "Up"},
        {"offset": 300.100, "device": "SW1", "event_type": "LINK", "interface": sw1["interfaces"]["to_rt"], "state": "up"},
        {"offset": 300.101, "device": "SW1", "event_type": "LINEPROTO", "interface": sw1["interfaces"]["to_rt"], "state": "up"}
    ]

    formatter = SyslogFormatter()
    previous_offset = 0

    # Thong ke ket qua gui Syslog
    sent_count = 0
    failed_count = 0

    for event in events:
        current_offset = event["offset"]
        if mode == "accelerated":
            elapsed = current_offset - previous_offset
            if elapsed > 0:
                clock.wait(elapsed)
        elif mode != "instant":
            raise ValueError("Mode phai la instant hoac accelerated")

        timestamp = clock.get_time_at(current_offset)
        device = devices[event["device"]]
        message = generator.generate_message(
            device_id=event["device"],
            event_type=event["event_type"],
            interface=event["interface"],
            state=event["state"]
        )

        metadata = {}
        if device["os"] == "IOS XR":
            metadata = {
                "node_id": "RP/0/RSP0/CPU0",
                "process_name": "ifmgr",
                "process_id": 397
            }

        raw_syslog = formatter.format_message(
            device=device,
            timestamp=timestamp,
            message=message,
            metadata=metadata
        )

        print(
            f"\n[SC-001] {event['device']} | "
            f"{event['event_type']} | {event['state']}"
        )
        if sender.send(raw_syslog):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = current_offset

    print("\n======================================")
    print("SC-001 HOAN TAT")
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("======================================")
