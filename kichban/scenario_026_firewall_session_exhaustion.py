"""SC-026: FortiGate session table exhaustion with overlapping incidents.

Scenario-specific synthetic logs only. No log builders or message bodies are
imported from SC-001 through SC-025.

Lab assumptions:
- SW1 and SW2 user traffic reaches shared protected services through RT and FW.
- RT has an IP SLA/reachability probe for a service beyond FW.
- FortiGate session capacity is represented by a simulated lab threshold.
- Session exhaustion messages are explicitly marked SIMULATION; they are not
  presented as exact native FortiOS event IDs or universal vendor messages.
- SW2 administrator authentication failures are a separate overlapping event,
  not a cause or consequence of the FW session issue.
"""

from syslog_formatter import SyslogFormatter


TIMELINE_SECONDS = 300


def _build_fw_event(level, message):
    """Build a distinct synthetic FortiOS-style event record for SC-026."""
    safe_message = message.replace('"', "'")
    return (
        'type="event" subtype="system" '
        f'level="{level}" '
        f'msg="SC-026 SIMULATION: {safe_message}"'
    )


def _build_rt_event(message):
    """Build an explicitly synthetic IOS XR observation from RT."""
    return f"SC-026 SIMULATION: {message}"


def _build_sw2_auth_failure(attempt, source_ip, username):
    """Build an independent IOS XE login-failure event on SW2."""
    return (
        f"%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: {username}] "
        f"[Source: {source_ip}] [localport: 22] "
        f"[Reason: Login Authentication Failed] "
        f"[SC-026 independent event attempt: {attempt}]"
    )


def _create_timeline(devices):
    """Return interleaved events ordered by simulated elapsed seconds."""
    fw = devices["FW"]
    rt = devices["RT"]
    sw2 = devices["SW2"]

    return [
        # Primary incident: session pressure grows on the shared FortiGate.
        (0, fw, "session_pressure_warning",
         _build_fw_event(
             "warning",
             "session usage reached 85 percent of the simulated session capacity"
         )),
        (15, fw, "session_pressure_critical",
         _build_fw_event(
             "alert",
             "session usage reached the simulated lab warning threshold; "
             "new-session allocation is under pressure"
         )),
        (25, rt, "probe_latency",
         _build_rt_event(
             "IP SLA probe to the protected service beyond FW shows elevated "
             "response time; RT-to-FW physical link remains up"
         )),
        # Independent incident overlaps the primary incident on SW2.
        (35, sw2, "sw2_admin_login_failure_1",
         _build_sw2_auth_failure(1, "192.0.2.160", "netadmin")),
        (45, fw, "session_capacity_reached",
         _build_fw_event(
             "alert",
             "configured lab session capacity reached; new session creation "
             "is failing in this simulation while existing sessions may remain"
         )),
        (55, rt, "probe_loss",
         _build_rt_event(
             "IP SLA probe to the protected service beyond FW is failing; "
             "TenGigE0/0/0/0 remains operational and no interface-down event "
             "is being simulated"
         )),
        (65, sw2, "sw2_admin_login_failure_2",
         _build_sw2_auth_failure(2, "192.0.2.160", "netadmin")),
        (80, rt, "service_path_degraded",
         _build_rt_event(
             "repeated probe failures confirm degraded reachability through "
             "the FW service path; routing adjacency and physical links are "
             "not declared down by this scenario"
         )),
        (95, fw, "session_pressure_persists",
         _build_fw_event(
             "alert",
             "session table remains at the simulated lab capacity; "
             "new connection attempts continue to fail in the simulation"
         )),
        (110, sw2, "sw2_admin_login_failure_3",
         _build_sw2_auth_failure(3, "192.0.2.160", "netadmin")),
        (125, rt, "probe_loss_persists",
         _build_rt_event(
             "IP SLA probe failures persist for the protected service; "
             "the observation is consistent with the FW session-capacity "
             "incident, not a routing-neighbor failure"
         )),
        # Recovery is driven by session entries aging out in the simulation.
        (155, fw, "session_usage_decreasing",
         _build_fw_event(
             "notice",
             "session usage is decreasing as simulated session entries expire; "
             "new-session allocation begins recovering"
         )),
        (180, rt, "probe_partial_recovery",
         _build_rt_event(
             "IP SLA probe to the protected service succeeds intermittently "
             "as new sessions begin to be accepted"
         )),
        (205, fw, "session_capacity_recovered",
         _build_fw_event(
             "notice",
             "session usage returned below the simulated lab threshold; "
             "new-session allocation is restored in the simulation"
         )),
        (225, rt, "probe_recovered",
         _build_rt_event(
             "IP SLA probe to the protected service is succeeding consistently; "
             "RT-to-FW physical link remained up throughout the incident"
         )),
        (255, fw, "monitoring_normal",
         _build_fw_event(
             "information",
             "session usage and new-session allocation returned to the "
             "normal simulated range"
         )),
        (285, rt, "incident_clear",
         _build_rt_event(
             "protected-service reachability monitoring returned to normal; "
             "SC-026 primary incident is resolved"
         )),
    ]


def run_scenario(topology, clock, generator, sender, mode="accelerated"):
    """Run SC-026 for 300 simulated seconds in instant or accelerated mode."""
    if mode not in ("instant", "accelerated"):
        raise ValueError("Mode phai la instant hoac accelerated")

    devices = {device["id"]: device for device in topology["devices"]}
    required = ("RT", "SW1", "SW2", "FW")
    missing = [device_id for device_id in required if device_id not in devices]
    if missing:
        raise ValueError(
            "Topology thieu thiet bi cho SC-026: " + ", ".join(missing)
        )

    expected_os = {"RT": "IOS XR", "SW1": "IOS XE", "SW2": "IOS XE", "FW": "FortiOS"}
    for device_id, os_name in expected_os.items():
        if devices[device_id].get("os") != os_name:
            raise ValueError(
                f"SC-026 yeu cau {device_id} su dung {os_name}"
            )

    formatter = SyslogFormatter()
    events = _create_timeline(devices)
    previous_offset = 0

    print("\n==============================================")
    print("SC-026: FORTIGATE SESSION TABLE EXHAUSTION")
    print("==============================================")
    print("Thiet bi gay ra su co chinh:", devices["FW"]["hostname"])
    print("Thiet bi quan sat anh huong:", devices["RT"]["hostname"])
    print("Nhanh nguoi dung di qua FW (gia dinh lab): SW1 va SW2")
    print("Su co doc lap chong lan:", devices["SW2"]["hostname"],
          "- administrator login failures")
    print("Gia dinh lab: RT co IP SLA probe den dich vu nam sau FW")
    print("Luu y: khong mo phong interface/link down hoac routing adjacency down")
    print("Tong so su kien:", len(events))
    print("Thoi luong timeline:", TIMELINE_SECONDS, "giay mo phong")
    print("----------------------------------------------")

    for offset, device, event_name, message in events:
        delay = offset - previous_offset
        if mode == "accelerated" and delay > 0:
            clock.wait(delay)

        timestamp = clock.get_time_at(offset)
        if device["os"] == "FortiOS":
            # Keep FortiOS date/time fields in its key-value raw-log body.
            message = (
                f'date={timestamp.strftime("%Y-%m-%d")} '
                f'time={timestamp.strftime("%H:%M:%S")} '
                f"eventtime={int(timestamp.timestamp())} {message}"
            )
            syslog_message = formatter.add_device_metadata(device, message)
        else:
            syslog_message = formatter.format_message(
                device=device,
                timestamp=timestamp,
                message=message,
                metadata={
                    "process_name": "SC026",
                    "process_id": 26026,
                },
            )

        print(
            f"\n[{timestamp}] [SC-026] {device['id']} "
            f"| +{offset:03d}s | {event_name}"
        )
        sender.send(syslog_message)
        previous_offset = offset

    print("\n==============================================")
    print("SC-026 COMPLETED")
    print("Tong so Syslog da gui:", len(events))
    print("Su co chinh: FortiGate session capacity reached, then recovered")
    print("Anh huong quan sat: RT IP SLA probe to protected service")
    print("Su co doc lap: 3 SW2 administrator login failures")
    print("==============================================")
