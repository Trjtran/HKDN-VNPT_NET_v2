def build_traffic_allowed_syslog(device, timestamp, session):
    """
    Tao raw FortiOS Traffic Forward log.

    Log ID: 0000000002
    Meaning: Allowed traffic
    Severity: Notice

    Cac IP, port, policy va session ID la du lieu mo phong.
    """

    date_text = timestamp.strftime("%Y-%m-%d")
    time_text = timestamp.strftime("%H:%M:%S")

    # eventtime duoc mo phong theo epoch nanoseconds
    eventtime = int(timestamp.timestamp() * 1_000_000_000)

    return (
        f'date={date_text} '
        f'time={time_text} '
        f'logid="0000000002" '
        f'type="traffic" '
        f'subtype="forward" '
        f'level="notice" '
        f'vd="root" '
        f'eventtime={eventtime} '
        f'srcip={session["srcip"]} '
        f'srcport={session["srcport"]} '
        f'srcintf="{session["srcintf"]}" '
        f'srcintfrole="undefined" '
        f'dstip={session["dstip"]} '
        f'dstport={session["dstport"]} '
        f'dstintf="{session["dstintf"]}" '
        f'dstintfrole="undefined" '
        f'sessionid={session["sessionid"]} '
        f'proto={session["proto"]} '
        f'action="accept" '
        f'policyid={session["policyid"]} '
        f'policytype="policy" '
        f'service="{session["service"]}" '
        f'duration={session["duration"]} '
        f'sentbyte={session["sentbyte"]} '
        f'rcvdbyte={session["rcvdbyte"]} '
        f'sentpkt={session["sentpkt"]} '
        f'rcvdpkt={session["rcvdpkt"]}'
    )


def run_scenario(topology, clock, generator, sender,
                 mode="accelerated"):
    """
    SC-024: FortiGate Traffic Allowed.

    Mo phong 5 phien forward traffic duoc Firewall cho phep.
    Moi phien tao mot ban tin Traffic Allowed.
    """

    device = next(
        (item for item in topology["devices"]
         if item["id"] == "FW"),
        None
    )

    if device is None:
        raise ValueError("Khong tim thay thiet bi FW")

    # Cac dia chi TEST-NET duoc dung cho mo phong.
    sessions = [
        {
            "offset": 0,
            "srcip": "192.0.2.10",
            "srcport": 51001,
            "srcintf": "port1",
            "dstip": "198.51.100.10",
            "dstport": 443,
            "dstintf": "port2",
            "sessionid": 10001,
            "proto": 6,
            "policyid": 1,
            "service": "HTTPS",
            "duration": 12,
            "sentbyte": 1250,
            "rcvdbyte": 8450,
            "sentpkt": 15,
            "rcvdpkt": 22
        },
        {
            "offset": 2,
            "srcip": "192.0.2.11",
            "srcport": 51002,
            "srcintf": "port1",
            "dstip": "198.51.100.20",
            "dstport": 80,
            "dstintf": "port2",
            "sessionid": 10002,
            "proto": 6,
            "policyid": 1,
            "service": "HTTP",
            "duration": 8,
            "sentbyte": 850,
            "rcvdbyte": 4200,
            "sentpkt": 10,
            "rcvdpkt": 16
        },
        {
            "offset": 5,
            "srcip": "192.0.2.12",
            "srcport": 51003,
            "srcintf": "port1",
            "dstip": "198.51.100.30",
            "dstport": 53,
            "dstintf": "port2",
            "sessionid": 10003,
            "proto": 17,
            "policyid": 2,
            "service": "DNS",
            "duration": 3,
            "sentbyte": 120,
            "rcvdbyte": 350,
            "sentpkt": 2,
            "rcvdpkt": 2
        },
        {
            "offset": 9,
            "srcip": "192.0.2.13",
            "srcport": 51004,
            "srcintf": "port1",
            "dstip": "198.51.100.40",
            "dstport": 443,
            "dstintf": "port2",
            "sessionid": 10004,
            "proto": 6,
            "policyid": 1,
            "service": "HTTPS",
            "duration": 15,
            "sentbyte": 2100,
            "rcvdbyte": 15200,
            "sentpkt": 25,
            "rcvdpkt": 40
        },
        {
            "offset": 14,
            "srcip": "192.0.2.14",
            "srcport": 51005,
            "srcintf": "port1",
            "dstip": "198.51.100.50",
            "dstport": 123,
            "dstintf": "port2",
            "sessionid": 10005,
            "proto": 17,
            "policyid": 3,
            "service": "NTP",
            "duration": 4,
            "sentbyte": 90,
            "rcvdbyte": 90,
            "sentpkt": 1,
            "rcvdpkt": 1
        }
    ]

    print("\n==============================================")
    print("SC-024: FORTIGATE TRAFFIC ALLOWED")
    print("==============================================")
    print(f"Thiet bi: {device['hostname']}")
    print(f"So luong phien mo phong: {len(sessions)}")
    print("Hanh dong Firewall: ACCEPT")

    previous_offset = 0

    for index, session in enumerate(sessions, start=1):

        offset = session["offset"]

        if mode == "accelerated":
            clock.wait(offset - previous_offset)

        timestamp = clock.get_time_at(offset)

        syslog_message = build_traffic_allowed_syslog(
            device=device,
            timestamp=timestamp,
            session=session
        )

        print(
            f"\n[{timestamp}] "
            f"Traffic Allowed - Session {index}"
        )

        sender.send(syslog_message)

        previous_offset = offset

    print("\n==============================================")
    print("SC-024 COMPLETED")
    print("==============================================")


if __name__ == "__main__":
    import os
    import sys

    BASE_DIR = os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    )

    sys.path.insert(0, BASE_DIR)
    sys.path.insert(0, os.path.join(BASE_DIR, "app"))

    from config_loader import load_topology
    from simulation_clock import SimulationClock
    from syslog_sender import SyslogSender

    topology = load_topology()
    clock = SimulationClock(speed=60)

    sender = SyslogSender(
        host="127.0.0.1",
        port=5514
    )

    try:
        run_scenario(
            topology,
            clock,
            generator=None,
            sender=sender,
            mode="accelerated"
        )
    finally:
        sender.close()