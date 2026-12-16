from syslog_formatter import SyslogFormatter


def build_denied_traffic_log(timestamp):
    """Tao FortiOS traffic/forward raw log theo schema logid 0000000013.

    IP, port, session va policy la du lieu lab mo phong.
    eventtime dung Unix epoch seconds theo vi du raw traffic log trong
    FortiOS 7.2.7 Log Reference. Cac truong khong co du lieu that duoc bo qua.
    """
    date_text = timestamp.strftime("%Y-%m-%d")
    time_text = timestamp.strftime("%H:%M:%S")
    eventtime = int(timestamp.timestamp())

    return (
        f'date={date_text} '
        f'time={time_text} '
        f'logid="0000000013" '
        f'type="traffic" '
        f'subtype="forward" '
        f'level="notice" '
        f'vd="root" '
        f'eventtime={eventtime} '
        f'srcip=192.0.2.10 '
        f'srcport=51520 '
        f'srcintf="port1" '
        f'srcintfrole="undefined" '
        f'dstip=198.51.100.20 '
        f'dstport=443 '
        f'dstintf="port2" '
        f'dstintfrole="undefined" '
        f'sessionid=123456 '
        f'proto=6 '
        f'action="deny" '
        f'policyid=1 '
        f'policytype="policy" '
        f'service="HTTPS" '
        f'duration=0 '
        f'sentbyte=0 '
        f'rcvdbyte=0 '
        f'sentpkt=0 '
        f'rcvdpkt=0'
    )


def run_scenario(topology, clock, generator, sender, mode="instant"):
    """SC-007: FortiGate tu choi mot traffic session."""
    print("\\n======================================")
    print("SC-007: FIREWALL TRAFFIC DENIED")
    print("======================================")

    fw = next((d for d in topology["devices"] if d["id"] == "FW"), None)
    if fw is None:
        raise ValueError("Khong tim thay thiet bi FW trong topology")

    timestamp = clock.get_time_at(0)
    raw_syslog = build_denied_traffic_log(timestamp)
    syslog_message = SyslogFormatter().add_device_metadata(fw, raw_syslog)

    print("\\n[SC-007] FW | Traffic Denied")
    sender.send(syslog_message)

    print("\\nSC-007 HOAN TAT")
    print("Tong so Syslog da gui: 1")
