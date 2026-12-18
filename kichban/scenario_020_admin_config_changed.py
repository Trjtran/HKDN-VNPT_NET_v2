from syslog_formatter import SyslogFormatter


def build_config_syslog(device, timestamp, logid, level,
                        logdesc, fields):
    """Tao raw FortiOS key-value log, giu nguyen cac field goc."""
    date_text = timestamp.strftime("%Y-%m-%d")
    time_text = timestamp.strftime("%H:%M:%S")
    eventtime = int(timestamp.timestamp() * 1_000_000_000)

    message = (
        f'date={date_text} '
        f'time={time_text} '
        f'logid="{logid}" '
        f'type="event" '
        f'subtype="system" '
        f'level="{level}" '
        f'devname="{device["hostname"]}" '
        f'vd="root" '
        f'eventtime="{eventtime}" '
        f'tz="+0700" '
        f'logdesc="{logdesc}"'
    )

    for key, value in fields.items():
        message += f' {key}="{value}"'

    return message


def run_scenario(topology, clock, generator, sender,
                 mode="accelerated"):
    """SC-020: FortiGate Admin Configuration Changed."""
    device = next(
        (item for item in topology["devices"] if item["id"] == "FW"),
        None
    )
    if device is None:
        raise ValueError("Khong tim thay thiet bi FW")

    formatter = SyslogFormatter()
    username = "admin"
    source_ip = "192.0.2.10"
    ui = f"https({source_ip})"
    config_transaction_id = 12001

    events = [
        {
            "offset": 0,
            "description": "Tao object cau hinh",
            "logid": "0100044545",
            "level": "information",
            "logdesc": "Object configured",
            "fields": {
                "user": username, "ui": ui, "action": "Add",
                "cfgobj": "SC020_POLICY", "cfgpath": "firewall.policy",
                "cfgtid": config_transaction_id, "msg": "Object configured"
            }
        },
        {
            "offset": 5,
            "description": "Thay doi thuoc tinh cau hinh",
            "logid": "0100044546",
            "level": "information",
            "logdesc": "Attribute configured",
            "fields": {
                "user": username, "ui": ui, "action": "Edit",
                "cfgpath": "firewall.policy",
                "cfgattr": "name[SC020_POLICY]",
                "cfgtid": config_transaction_id, "msg": "Attribute configured"
            }
        },
        {
            "offset": 10,
            "description": "Quan tri vien ket thuc phien",
            "logid": "0100032102",
            "level": "alert",
            "logdesc": "Configuration changed",
            "fields": {
                "user": username, "ui": ui,
                "msg": "Configuration is changed in the admin session"
            }
        }
    ]

    print("\n==============================================")
    print("SC-020: FORTIGATE ADMIN CONFIGURATION CHANGED")
    print("==============================================")
    print(f"Thiet bi: {device['hostname']}")
    print(f"Administrator: {username}")
    print(f"Source IP: {source_ip}")
    print(f"So luong Syslog: {len(events)}")

    # Thong ke ket qua gui Syslog
    sent_count = 0
    failed_count = 0

    previous_offset = 0
    for event in events:
        offset = event["offset"]
        if mode == "accelerated":
            clock.wait(offset - previous_offset)
        elif mode != "instant":
            raise ValueError("Mode phai la instant hoac accelerated")

        timestamp = clock.get_time_at(offset)
        raw_syslog = build_config_syslog(
            device=device, timestamp=timestamp, logid=event["logid"],
            level=event["level"], logdesc=event["logdesc"],
            fields=event["fields"]
        )
        syslog_message = formatter.add_device_metadata(device, raw_syslog)
        print(f"\n[{timestamp}] {event['description']}")

        if sender.send(syslog_message):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = offset

    print("\n==============================================")
    print("SC-020 COMPLETED")
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("==============================================")


if __name__ == "__main__":
    import os
    import sys

    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, BASE_DIR)
    sys.path.insert(0, os.path.join(BASE_DIR, "app"))

    from config_loader import load_topology
    from simulation_clock import SimulationClock
    from syslog_sender import SyslogSender

    topology = load_topology()
    clock = SimulationClock(speed=60)
    sender = SyslogSender(host="127.0.0.1", port=5514)

    try:
        run_scenario(topology, clock, generator=None, sender=sender,
                     mode="accelerated")
    finally:
        sender.close()
