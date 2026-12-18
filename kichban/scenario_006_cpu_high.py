from syslog_formatter import SyslogFormatter


def run_scenario(topology, clock, generator, sender, mode="instant"):
    """SC-006: CPU SW1 vuot nguong roi tro ve duoi nguong.

    Can cau hinh CPU threshold tren thiet bi mo phong neu muon thiet bi that
    tu phat log. Trong project, cac gia tri CPU/PID la du lieu mo phong.
    Khoang 60 giay giua hai moc la gia dinh cua kich ban.
    """
    print("\n======================================")
    print("SC-006: CPU HIGH - SW1")
    print("======================================")

    devices = {device["id"]: device for device in topology["devices"]}
    sw1 = devices["SW1"]
    if sw1["os"] != "IOS XE":
        raise ValueError("SC-006 yeu cau thiet bi IOS XE")

    formatter = SyslogFormatter()
    events = [
        {
            "offset": 0,
            "cpu": 91,
            "description": "CPU vuot nguong rising",
            "message": (
                "%SYS-1-CPURISINGTHRESHOLD: Threshold: Total CPU Utilization"
                "(Total/Intr): 91%/2%, Top 3 processes(Pid/Util): "
                "100/35%, 200/25%, 300/15%"
            )
        },
        {
            "offset": 60,
            "cpu": 25,
            "description": "CPU giam xuong duoi nguong falling",
            "message": (
                "%SYS-1-CPUFALLINGTHRESHOLD: Threshold: Total CPU Utilization"
                "(Total/Intr) 25%/0%."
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
            device=sw1,
            timestamp=timestamp,
            message=event["message"]
        )

        print(
            f"\n[SC-006] SW1 | CPU: {event['cpu']}% | "
            f"{event['description']} | {timestamp}"
        )
        if sender.send(raw_syslog):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = current_offset

    print("\n======================================")
    print("SC-006 HOAN TAT")
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("======================================")
