from syslog_formatter import SyslogFormatter


def run_scenario(topology, clock, generator, sender, mode="accelerated"):
    """SC-009: BGP malformed UPDATE va attribute filtering tren IOS XR.

    Message body duoc doi chieu theo tai lieu Cisco ASR 9000 IOS XR 7.11.x.
    Neighbor/prefix la du lieu mo phong. Cac moc thoi gian 0/65/130 giay
    la lich mo phong; Cisco chi quy dinh rate-limit cho MALFORM_UPDATE va
    quy tac mot lan/neighbor/action cho UPDATE_FILTERED, khong quy dinh
    khoang cach 65 giay giua cac loai log khac nhau.
    """
    print("\n==============================================")
    print("SC-009: BGP MALFORMED UPDATE & ATTRIBUTE FILTERING")
    print("==============================================")

    devices = {device["id"]: device for device in topology["devices"]}
    rt = devices["RT"]
    if rt["os"] != "IOS XR":
        raise ValueError("SC-009 yeu cau thiet bi IOS XR")

    neighbor_ip = "10.10.10.2"  # IP mo phong
    formatter = SyslogFormatter()

    events = [
        {
            "offset": 0,
            "description": "BGP nhan malformed UPDATE",
            "message": (
                f'%ROUTING-BGP-3-MALFORM_UPDATE : Malformed UPDATE message '
                f'received from neighbor {neighbor_ip} - message length 90 bytes, '
                f'error flags 0x00000840, action taken "TreatAsWithdraw". '
                f'Error details: "Error 0x00000800, Field "Attr-missing", '
                f'Attribute 1 (Flags 0x00, Length 0), Data []"'
            )
        },
        {
            "offset": 65,
            "description": "BGP loc bo attribute (DiscardAttr)",
            "message": (
                f'%ROUTING-BGP-5-UPDATE_FILTERED : One or more attributes were '
                f'filtered from UPDATE message received from neighbor {neighbor_ip} '
                f'- message length 173 bytes, action taken "DiscardAttr". '
                f'Filtering details: "Attribute 16 (Flags 0xc0): Action '
                f'"DiscardAttr"". NLRIs: [IPv4 Unicast] 203.0.113.0/24'
            )
        },
        {
            "offset": 130,
            "description": "BGP xu ly attribute theo TreatAsWdr",
            "message": (
                f'%ROUTING-BGP-5-UPDATE_FILTERED : One or more attributes were '
                f'filtered from UPDATE message received from neighbor {neighbor_ip} '
                f'- message length 166 bytes, action taken "TreatAsWdr". '
                f'Filtering details: "Attribute 4 (Flags 0xc0): Action '
                f'"TreatAsWdr"". NLRIs: [IPv4 Unicast] 198.51.100.0/24'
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
                "process_id": 1037  # PID theo mau Cisco; profile mo phong
            }
        )

        print(f"\n[{timestamp}] {event['description']}")

        if sender.send(raw_syslog):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = current_offset

    print("\n==============================================")
    print("SC-009 COMPLETED")
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("==============================================")
