from syslog_formatter import SyslogFormatter


def run_scenario(topology, clock, generator, sender, mode="instant"):
    """SC-005: BGP neighbor Down/Up tren Cisco IOS XR.

    Neighbor IP va AS la thong so mo phong. Khoang 30 giay la thoi gian
    mo phong, khong phai thoi gian hoi phuc duoc Cisco quy dinh.
    """
    print("\n======================================")
    print("SC-005: BGP NEIGHBOR DOWN / UP")
    print("======================================")

    devices = {device["id"]: device for device in topology["devices"]}
    rt = devices["RT"]
    if rt["os"] != "IOS XR":
        raise ValueError("SC-005 yeu cau thiet bi IOS XR")

    neighbor_ip = "10.10.10.2"  # IP mo phong
    remote_as = 65002           # AS mo phong
    formatter = SyslogFormatter()

    events = [
        {
            "offset": 0,
            "state": "Down",
            "message": (
                f"%ROUTING-BGP-5-ADJCHANGE : neighbor {neighbor_ip} Down "
                f"(VRF: default) (AS: {remote_as})"
            )
        },
        {
            "offset": 30,
            "state": "Up",
            "message": (
                f"%ROUTING-BGP-5-ADJCHANGE : neighbor {neighbor_ip} Up "
                f"(VRF: default) (AS: {remote_as})"
            )
        }
    ]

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
        raw_syslog = formatter.format_message(
            device=rt,
            timestamp=timestamp,
            message=event["message"],
            metadata={
                "node_id": "RP/0/RSP0/CPU0",
                "process_name": "bgp",
                "process_id": 1056  # PID gia lap; mau Cisco co PID bgp khac nhau
            }
        )

        print(f"\n[SC-005] RT | BGP Neighbor | {event['state']} | {timestamp}")

        if sender.send(raw_syslog):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = current_offset

    print("\n======================================")
    print("SC-005 HOAN TAT")
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("======================================")
