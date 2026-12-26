from syslog_formatter import SyslogFormatter


def build_admin_login_failed_log(timestamp, username, source_ip, destination_ip,
                                 method="https"):
    """Tao FortiOS Event/System Admin login failed log.

    Log ID 0100032002 va cac field theo mau Fortinet.
    IP, username, thoi diem va lan thu la du lieu mo phong.
    eventtime dung epoch seconds theo mau raw event log trong Log Reference.
    """
    date_text = timestamp.strftime("%Y-%m-%d")
    time_text = timestamp.strftime("%H:%M:%S")
    eventtime = int(timestamp.timestamp())
    ui = f"{method}({source_ip})"
    msg = (
        f"Administrator {username} login failed from {ui} "
        f"because of invalid password"
    )

    return (
        f'date={date_text} '
        f'time={time_text} '
        f'logid="0100032002" '
        f'type="event" '
        f'subtype="system" '
        f'level="alert" '
        f'vd="root" '
        f'eventtime={eventtime} '
        f'logdesc="Admin login failed" '
        f'sn="0" '
        f'user="{username}" '
        f'ui="{ui}" '
        f'method="{method}" '
        f'srcip={source_ip} '
        f'dstip={destination_ip} '
        f'action="login" '
        f'status="failed" '
        f'reason="passwd_invalid" '
        f'msg="{msg}"'
    )


def run_scenario(topology, clock, generator, sender, mode="accelerated"):
    """SC-019: mo phong mot dot nhieu lan admin login that bai."""
    fw = next((d for d in topology["devices"] if d["id"] == "FW"), None)
    if fw is None:
        raise ValueError("Khong tim thay thiet bi FW trong topology")

    formatter = SyslogFormatter()
    username = "admin"
    source_ip = "192.0.2.10"
    destination_ip = "192.0.2.1"
    events = [0, 5, 10, 15, 20]

    print("\n======================================")
    print("SC-019: FORTIGATE ADMIN LOGIN FAILED")
    print("======================================")
    print(f"Thiet bi: {fw['hostname']}")
    print(f"Username: {username}")
    print(f"Source IP: {source_ip}")
    print(f"So luong Syslog: {len(events)}")

    # Thong ke ket qua gui Syslog
    sent_count = 0
    failed_count = 0

    previous_offset = 0
    for index, offset in enumerate(events, start=1):
        if mode == "accelerated":
            delay = offset - previous_offset
            if delay > 0:
                clock.wait(delay)
        elif mode != "instant":
            raise ValueError("Mode phai la instant hoac accelerated")

        timestamp = clock.get_time_at(offset)
        raw_syslog = build_admin_login_failed_log(
            timestamp, username, source_ip, destination_ip
        )
        syslog_message = formatter.add_device_metadata(fw, raw_syslog)
        print(f"\n[{timestamp}] Lan dang nhap that bai thu {index}")

        if sender.send(syslog_message):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = offset

    print("\n======================================")
    print("SC-019 COMPLETED")
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("======================================")
