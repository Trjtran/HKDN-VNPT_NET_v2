def build_ssh_login_failed_log(username, source_ip, local_port=22):
    """
    Tao Syslog dang Cisco IOS XE cho SSH authentication failure.

    Cau truc message tham chieu mau log Cisco Catalyst:
    %SEC_LOGIN-4-LOGIN_FAILED
    """

    return (
        f"%SEC_LOGIN-4-LOGIN_FAILED: "
        f"Login failed [user: {username}] "
        f"[Source: {source_ip}] "
        f"[localport: {local_port}] "
        f"[Reason: Login Authentication Failed]"
    )


def run_scenario(topology, clock, generator, sender, mode="accelerated"):
    """
    SC-025: Mo phong SSH Brute Force vao Cisco Catalyst 9300 SW1.

    Day la log mo phong, khong thuc hien ket noi SSH hay tan cong thiet bi that.

    Dien bien:
    - 5 lan dang nhap that bai ban dau.
    - 5 lan tiep theo voi tan suat nhanh hon.
    - Tat ca deu tu mot dia chi IP nguon.
    """

    if mode not in ("instant", "accelerated"):
        raise ValueError("Mode phai la instant hoac accelerated")

    # Tim SW1 trong topology
    sw1 = next(
        (device for device in topology["devices"]
         if device["id"] == "SW1"),
        None
    )

    if sw1 is None:
        raise ValueError("Khong tim thay SW1 trong topology")

    if sw1.get("os") != "IOS XE":
        raise ValueError(
            "SC-025 yeu cau SW1 su dung Cisco IOS XE"
        )

    username = "admin"
    source_ip = "192.0.2.100"  # TEST-NET-1, IP mo phong
    local_port = 22

    # 10 lan dang nhap that bai.
    # Giai doan dau: moi lan cach nhau 5 giay.
    # Giai doan sau: moi lan cach nhau 2 giay.
    events = [
        {"offset": 0, "phase": "Initial attempts"},
        {"offset": 5, "phase": "Initial attempts"},
        {"offset": 10, "phase": "Initial attempts"},
        {"offset": 15, "phase": "Initial attempts"},
        {"offset": 20, "phase": "Initial attempts"},
        {"offset": 22, "phase": "Increasing frequency"},
        {"offset": 24, "phase": "Increasing frequency"},
        {"offset": 26, "phase": "Increasing frequency"},
        {"offset": 28, "phase": "Increasing frequency"},
        {"offset": 30, "phase": "Increasing frequency"}
    ]

    formatter = None

    # Su dung formatter chung cua project
    from syslog_formatter import SyslogFormatter
    formatter = SyslogFormatter()

    print("\n==============================================")
    print("SC-025: SSH BRUTE FORCE - CATALYST 9300 SW1")
    print("==============================================")
    print(f"Target device : {sw1['hostname']}")
    print(f"Model         : {sw1['model']}")
    print(f"Operating OS  : {sw1['os']}")
    print(f"Username      : {username}")
    print(f"Source IP     : {source_ip}")
    print(f"SSH port      : {local_port}")
    print(f"Total attempts: {len(events)}")
    print("----------------------------------------------")

    # Thong ke ket qua gui Syslog
    sent_count = 0
    failed_count = 0

    previous_offset = 0

    for index, event in enumerate(events, start=1):
        offset = event["offset"]

        if mode == "accelerated":
            delay = offset - previous_offset
            if delay > 0:
                clock.wait(delay)

        timestamp = clock.get_time_at(offset)

        message = build_ssh_login_failed_log(
            username=username,
            source_ip=source_ip,
            local_port=local_port
        )

        # SW1 la IOS XE, su dung formatter chung.
        raw_syslog = formatter.format_message(
            device=sw1,
            timestamp=timestamp,
            message=message
        )

        print(
            f"\n[{timestamp}] "
            f"Attempt {index}/{len(events)}"
        )
        print(f"Phase : {event['phase']}")

        if sender.send(raw_syslog):
            sent_count += 1
        else:
            failed_count += 1

        previous_offset = offset

    print("\n==============================================")
    print("SC-025 COMPLETED")
    print("Target device:", sw1["hostname"])
    print("Tong so Syslog thu gui:", len(events))
    print("Gui thanh cong tai socket:", sent_count)
    print("Gui that bai tai socket:", failed_count)
    print("Result: All SSH authentication attempts failed")
    print("==============================================")