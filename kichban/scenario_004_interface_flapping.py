from syslog_formatter import SyslogFormatter


def run_scenario(topology, clock, generator, sender, mode="instant"):
    """SC-004: Mo phong interface tren RT flap 3 chu ky.

    Khoang Down/Up 10 giay va khoang giua cac chu ky la gia dinh mo phong,
    khong phai timer mac dinh do Cisco quy dinh.
    """
    print("\n======================================")
    print("SC-004: INTERFACE FLAPPING - RT")
    print("======================================")

    devices = {device["id"]: device for device in topology["devices"]}
    rt = devices["RT"]
    interface = rt["interfaces"]["to_sw1"]
    formatter = SyslogFormatter()

    events = []
    offset = 0
    for _ in range(3):
        events.append({"offset": offset, "state": "Down"})
        events.append({"offset": offset + 10, "state": "Up"})
        offset += 20

    # Thong ke ket qua gui Syslog
    sent_count = 0
    failed_count = 0

    previous_offset = 0
    for event in events:
        current_offset = event["offset"]
        if mode == "accelerated":
            elapsed = current_offset - previous_offset
            if elapsed > 0:
                clock.wait(elapsed)
        elif mode != "instant":
            raise ValueError("Mode phai la instant hoac accelerated")

        timestamp = clock.get_time_at(current_offset)
        message = generator.generate_message(
            device_id="RT",
            event_type="LINK",
            interface=interface,
            state=event["state"]
        )
        raw_syslog = formatter.format_message(
            device=rt,
            timestamp=timestamp,
            message=message,
            metadata={
                "node_id": "RP/0/RSP0/CPU0",
                "process_name": "ifmgr",
                "process_id": 397  # PID gia lap
            }
        )

        print(f"\n[SC-004] RT | {interface} | {event['state']} | {timestamp}")

        if sender.send(raw_syslog):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = current_offset

    print("\n======================================")
    print("SC-004 HOAN TAT")
    print("So chu ky Flapping: 3")
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("======================================")
