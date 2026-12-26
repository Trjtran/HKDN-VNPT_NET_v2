from scenario_001_rt_sw1_link_down import build_syslog
from syslog_formatter import SyslogFormatter


def build_fortigate_syslog(device, timestamp, interface, status):
    """Tao raw FortiOS Event/System log theo schema Log Reference 7.2.7.

    logid 0100020090: Interface link status changed.
    Timestamp/eventtime va gia tri status duoc mo phong.
    FortiGate serial/device ID khong co trong topology nen khong tu dien devid.
    """
    date_text = timestamp.strftime("%Y-%m-%d")
    time_text = timestamp.strftime("%H:%M:%S")
    eventtime = int(timestamp.timestamp())

    # FortiOS raw key-value log; khong chen hostname Cisco-style vao dau.
    return (
        f'date={date_text} '
        f'time={time_text} '
        f'logid="0100020090" '
        f'type="event" '
        f'subtype="system" '
        f'level="notice" '
        f'vd="root" '
        f'eventtime={eventtime} '
        f'tz="+0700" '
        f'logdesc="Interface link status changed" '
        f'status="{status}" '
        f'intf="{interface}" '
        f'msg="Interface {interface} link status changed"'
    )


def run_scenario(topology, clock, generator, sender, mode="instant"):
    """SC-003: FW-RT link failure and recovery."""
    print("\n======================================")
    print("SC-003: FW - RT LINK FAILURE")
    print("======================================")

    devices = {device["id"]: device for device in topology["devices"]}
    fw = devices["FW"]
    rt = devices["RT"]
    fw_interface = fw["interfaces"]["to_rt"]
    rt_interface = rt["interfaces"]["to_fw"]

    events = [
        {"offset": 0, "device": "FW", "state": "down"},
        {"offset": 0.1, "device": "RT", "state": "Down"},
        {"offset": 300, "device": "FW", "state": "up"},
        {"offset": 300.1, "device": "RT", "state": "Up"},
    ]

    # Thong ke ket qua gui Syslog
    sent_count = 0
    failed_count = 0

    previous_offset = 0
    for event in events:
        offset = event["offset"]
        if mode == "accelerated":
            delay = offset - previous_offset
            if delay > 0:
                clock.wait(delay)
        elif mode != "instant":
            raise ValueError("Mode phai la instant hoac accelerated")

        timestamp = clock.get_time_at(offset)
        if event["device"] == "FW":
            raw_syslog = build_fortigate_syslog(
                fw, timestamp, fw_interface, event["state"]
            )
            # Them metadata dinh danh cho log FW, giu nguyen raw FortiOS.
            raw_syslog = SyslogFormatter().add_device_metadata(fw, raw_syslog)
        else:
            message = generator.generate_message(
                device_id="RT", event_type="LINK",
                interface=rt_interface, state=event["state"]
            )
            raw_syslog = build_syslog("RT", rt, timestamp, message)

        print(f'\n[SC-003] {event["device"]} | {event["state"]}')
        if sender.send(raw_syslog):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = offset

    print("\n======================================")
    print("SC-003 HOAN TAT")
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("======================================")
