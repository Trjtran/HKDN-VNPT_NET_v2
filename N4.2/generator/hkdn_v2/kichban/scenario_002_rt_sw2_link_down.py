from syslog_formatter import SyslogFormatter


def run_scenario(topology, clock, generator, sender, mode="instant"):
    """SC-002: Mat ket noi vat ly giua RT va SW2, sau do khoi phuc."""

    print("\n======================================")
    print("SC-002: RT - SW2 PHYSICAL LINK FAILURE")
    print("======================================")

    devices = {device["id"]: device for device in topology["devices"]}
    rt = devices["RT"]
    sw2 = devices["SW2"]

    events = [
        {"offset": 0.000, "device": "RT", "event_type": "LINK", "interface": rt["interfaces"]["to_sw2"], "state": "Down"},
        {"offset": 0.001, "device": "RT", "event_type": "LINEPROTO", "interface": rt["interfaces"]["to_sw2"], "state": "Down"},
        {"offset": 0.100, "device": "SW2", "event_type": "LINK", "interface": sw2["interfaces"]["to_rt"], "state": "down"},
        {"offset": 0.101, "device": "SW2", "event_type": "LINEPROTO", "interface": sw2["interfaces"]["to_rt"], "state": "down"},
        {"offset": 300.000, "device": "RT", "event_type": "LINK", "interface": rt["interfaces"]["to_sw2"], "state": "Up"},
        {"offset": 300.001, "device": "RT", "event_type": "LINEPROTO", "interface": rt["interfaces"]["to_sw2"], "state": "Up"},
        {"offset": 300.100, "device": "SW2", "event_type": "LINK", "interface": sw2["interfaces"]["to_rt"], "state": "up"},
        {"offset": 300.101, "device": "SW2", "event_type": "LINEPROTO", "interface": sw2["interfaces"]["to_rt"], "state": "up"}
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
            f"\n[SC-002] {event['device']} | "
            f"{event['event_type']} | {event['state']}"
        )
        if sender.send(raw_syslog):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = current_offset

    print("\n======================================")
    print("SC-002 HOAN TAT")
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("======================================")
