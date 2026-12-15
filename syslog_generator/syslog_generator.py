"""VNPT N4.2: event-driven network Syslog simulation, not device firmware."""
from datetime import datetime, timedelta
from math import isfinite
from dataclasses import dataclass
import re
import ipaddress
import socket
from pathlib import Path
import yaml
import argparse


# Virtual Clock

class VirtualClock:
    """Dong ho Fake Time dung chung cho toan bo thiet bi."""
    def __init__(self, start_time):
        if not isinstance(start_time, datetime) or start_time.utcoffset() is None:
            raise ValueError("Timezone-aware start time required")
        self.current = start_time

    @classmethod
    def from_iso(cls, value):
        if not isinstance(value, str):
            raise ValueError("Start time must be an ISO-8601 string")
        try:
            return cls(datetime.fromisoformat(value))
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid timezone-aware ISO-8601 start time") from exc

    def advance(self, seconds=0, minutes=0):
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not isfinite(v)
               for v in (seconds, minutes)):
            raise ValueError("Clock increments must be finite numbers")
        delta = timedelta(seconds=seconds, minutes=minutes)
        if delta.total_seconds() < 0:
            raise ValueError("Clock cannot move backwards")
        self.current += delta
        return self.current



# Event Model

@dataclass
class SyslogEvent:
    """Event noi bo; payload duoc formatter tao ra chi la ban mo phong."""
    event_id: str
    scenario_id: str
    device: str
    vendor: str
    timestamp: datetime
    severity: int
    event_type: str
    message: str
    fields: dict
    verification_status: str = "SIMULATED"

    def __post_init__(self):
        for name in ("event_id", "scenario_id", "device", "vendor", "event_type"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.timestamp, datetime) or self.timestamp.utcoffset() is None:
            raise ValueError("Timezone-aware timestamp required")
        if type(self.severity) is not int or not 0 <= self.severity <= 7:
            raise ValueError("Severity must be an integer from 0 to 7")
        if not isinstance(self.message, str) or not isinstance(self.fields, dict):
            raise ValueError("message must be text and fields must be a dictionary")
        if self.verification_status != "SIMULATED":
            raise ValueError("Generated events must be marked SIMULATED")


@dataclass(frozen=True)
class IngressFrame:
    """Quan sat L2 toi thieu; VLAN la VLAN ingress da duoc phan giai."""
    device: str
    ingress_port: str
    source_mac: str
    vlan: int

    def __post_init__(self):
        if not isinstance(self.device, str) or not self.device.strip():
            raise ValueError("Invalid frame device")
        if not isinstance(self.ingress_port, str) or not self.ingress_port.strip():
            raise ValueError("Invalid ingress port")
        if not isinstance(self.source_mac, str) or not re.fullmatch(
            r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}", self.source_mac
        ):
            raise ValueError("source_mac must use Cisco dotted MAC format")
        if type(self.vlan) is not int or not 1 <= self.vlan <= 4094:
            raise ValueError("VLAN must be an integer from 1 to 4094")


# Device Manager

class DeviceManager:
    """Quan ly state interface; chi cho phep log khi state thay doi."""
    def __init__(self):
        self.interfaces = {}
        self.links = set()

    @staticmethod
    def validate_state(state):
        if state not in ("UP", "DOWN"):
            raise ValueError("Interface state must be UP or DOWN")

    @staticmethod
    def validate_endpoint(device, interface):
        if not isinstance(device, str) or not device.strip():
            raise ValueError("Invalid device name")
        if not isinstance(interface, str) or not interface.strip():
            raise ValueError("Invalid interface name")

    def register_interface(self, device, interface, state="UP"):
        self.validate_endpoint(device, interface)
        self.validate_state(state)
        key = (device, interface)
        if key in self.interfaces:
            raise ValueError("Interface already registered")
        self.interfaces[key] = state

    def get_state(self, device, interface):
        return self.interfaces[(device, interface)]

    def set_state(self, device, interface, state):
        self.validate_state(state)
        key = (device, interface)
        old = self.interfaces[key]
        if any(key in link for link in self.links):
            raise ValueError("Linked interface must be updated via set_link_state")
        if old == state:
            return False
        self.interfaces[key] = state
        return True

    def register_link(self, endpoints):
        keys = tuple(endpoints)
        if len(keys) != 2 or len(set(keys)) != 2:
            raise ValueError("A link requires two distinct endpoints")
        states = [self.interfaces[key] for key in keys]
        if states[0] != states[1] or any(set(keys) & link for link in self.links):
            raise ValueError("Link endpoints must have matching state and be unused")
        self.links.add(frozenset(keys))

    def set_link_state(self, endpoints, state):
        self.validate_state(state)
        keys = tuple(endpoints)
        if len(keys) != 2 or len(set(keys)) != 2:
            raise ValueError("A link requires two distinct endpoints")
        old = [self.interfaces[key] for key in keys]
        link = frozenset(keys)
        if link not in self.links:
            raise ValueError("Unregistered link")
        changed = [key for key, value in zip(keys, old) if value != state]
        for key in keys:
            self.interfaces[key] = state
        return changed


# Incident Manager

class IncidentManager:
    """Quan ly vong doi mot lan: chua co -> ACTIVE -> RECOVERED."""
    def __init__(self):
        self.incidents = {}

    def start(self, scenario_id, timestamp):
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            raise ValueError("Invalid scenario ID")
        if not isinstance(timestamp, datetime) or timestamp.utcoffset() is None:
            raise ValueError("Timezone-aware timestamp required")
        if scenario_id in self.incidents:
            raise ValueError("Incident already exists")
        self.incidents[scenario_id] = {
            "status": "ACTIVE", "started_at": timestamp, "recovered_at": None
        }

    def recover(self, scenario_id, timestamp):
        item = self.incidents.get(scenario_id)
        if item is None:
            raise KeyError(scenario_id)
        if not isinstance(timestamp, datetime) or timestamp.utcoffset() is None:
            raise ValueError("Timezone-aware timestamp required")
        if item["status"] != "ACTIVE":
            raise ValueError("Only an ACTIVE incident can be recovered")
        if timestamp < item["started_at"]:
            raise ValueError("Recovery precedes start")
        item["status"] = "RECOVERED"
        item["recovered_at"] = timestamp

    def is_active(self, scenario_id):
        item = self.incidents.get(scenario_id)
        return bool(item and item["status"] == "ACTIVE")


# Formatter

class SyslogFormatter:
    """Application-generated RFC5424 envelope; vendor payloads are not captures."""
    def __init__(self, facilities=None):
        self.facilities = {v: 23 for v in ('FORTIGATE', 'IOS_XR', 'IOS_XE')}
        if facilities is not None:
            if not isinstance(facilities, dict) or set(facilities) != set(self.facilities):
                raise ValueError('Specify facilities for exactly the three vendors')
            self.facilities.update(facilities)
        if any(type(v) is not int or not 0 <= v <= 23 for v in self.facilities.values()):
            raise ValueError('Invalid facility')

    def format(self, event):
        if type(event.severity) is not int or not 0 <= event.severity <= 7:
            raise ValueError('Invalid severity')
        if event.timestamp.utcoffset() is None:
            raise ValueError('Timezone required')
        handlers = {'FORTIGATE': self.format_fortigate, 'IOS_XR': self.format_ios_xr, 'IOS_XE': self.format_ios_xe}
        if event.vendor not in handlers:
            raise ValueError('Unknown vendor')
        payload = handlers[event.vendor](event)
        pri = self.facilities[event.vendor] * 8 + event.severity
        # APP-NAME explicitly identifies this as generator output, not a device capture.
        return f'<{pri}>1 {event.timestamp.isoformat()} {event.device} syslog-sim - - - {payload}'

    @staticmethod
    def format_fortigate(event):
        if event.event_type == 'TRAFFIC_DENY' and event.severity == 4:
            f = event.fields
            required = {'action', 'sessionid', 'policyid', 'srcip', 'dstip', 'dstport', 'proto'}
            if not required.issubset(f) or f['action'] != 'deny':
                raise ValueError('Expected a complete denied-session record')
            try:
                ipaddress.ip_address(f['srcip'])
                ipaddress.ip_address(f['dstip'])
            except (KeyError, ValueError, TypeError) as exc:
                raise ValueError('Invalid source or destination IP') from exc
            if type(f['dstport']) is not int or not 1 <= f['dstport'] <= 65535:
                raise ValueError('Invalid destination port')
            if type(f['proto']) is not int or not 0 <= f['proto'] <= 255:
                raise ValueError('Invalid IP protocol number')
            if type(f['sessionid']) is not int or f['sessionid'] < 0 or type(f['policyid']) is not int or f['policyid'] < 0:
                raise ValueError('Invalid session or policy ID')
            return ('logid="0000000003" type="traffic" subtype="forward" level="warning" '
                    f'srcip={f["srcip"]} dstip={f["dstip"]} dstport={f["dstport"]} '
                    f'proto={f["proto"]} action="deny" policyid={f["policyid"]} '
                    f'policyname="LAB-DENY-HTTPS" sessionid={f["sessionid"]}')
        if event.event_type in ('INTERFACE_UP', 'INTERFACE_DOWN') and event.severity == 5:
            port, state = SyslogFormatter.link_fields(event)
            # FortiOS 7.4.8: event=01, system=00, message=020090.
            # Status enum and message text remain simulated.
            return (f'logid="0100020090" type="event" subtype="system" level="notice" intf="{port}" '
                    f'status="{state.lower()}" msg="Interface {port} link status changed to {state.lower()}"')
        raise ValueError('Unsupported FortiGate event')

    @staticmethod
    def format_ios_xr(event):
        if event.event_type not in ('INTERFACE_UP', 'INTERFACE_DOWN') or event.severity != 3:
            raise ValueError('Unsupported IOS XR event/severity')
        port, state = SyslogFormatter.link_fields(event)
        return f'%PKT_INFRA-LINK-3-UPDOWN: Interface {port}, changed state to {state.title()}'

    @staticmethod
    def format_ios_xe(event):
        if event.event_type == 'MAC_FLAPPING' and event.severity == 4:
            f = event.fields
            if not all(isinstance(f.get(k), str) and f[k] and not any(c in f[k] for c in ' \r\n"')
                       for k in ('previous_port', 'learned_port')):
                raise ValueError('Invalid MAC move ports')
            a, b = (f[k].replace('GigabitEthernet', 'Gi', 1) for k in ('previous_port', 'learned_port'))
            if a == b:
                raise ValueError('MAC move requires distinct ports')
            if not isinstance(f.get('mac'), str) or type(f.get('vlan')) is not int or not 1 <= f['vlan'] <= 4094:
                raise ValueError('Invalid MAC/VLAN fields')
            if not re.fullmatch(r'(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}', f['mac']):
                raise ValueError('Invalid Cisco dotted MAC address')
            return f'%SW_MATM-4-MACFLAP_NOTIF: Host {f["mac"]} in vlan {f["vlan"]} is flapping between port {a} and port {b}'
        if event.event_type in ('INTERFACE_UP', 'INTERFACE_DOWN') and event.severity == 3:
            port, state = SyslogFormatter.link_fields(event)
            return f'%LINK-3-UPDOWN: Interface {port}, changed state to {state.lower()}'
        raise ValueError('Unsupported IOS XE event/severity')

    @staticmethod
    def link_fields(event):
        port, state = event.fields['interface'], event.fields['state']
        if state not in ('UP', 'DOWN') or event.event_type != 'INTERFACE_' + state:
            raise ValueError('Inconsistent interface event')
        if not isinstance(port, str) or not port or any(c in port for c in '\r\n"'):
            raise ValueError('Invalid interface')
        return port, state


# Sender

class SyslogSender:
    """Gui mot message ra console, file va/hoac mot UDP datagram."""
    def __init__(self, output_path=None, udp_enabled=False, udp_host='127.0.0.1', udp_port=5514, append=False):
        if not isinstance(udp_port, int) or isinstance(udp_port, bool) or not 1 <= udp_port <= 65535:
            raise ValueError('Invalid UDP port')
        if not isinstance(udp_host, str) or not udp_host.strip():
            raise ValueError('Invalid UDP host')
        self.output_path = Path(output_path) if output_path else None
        self.udp_host, self.udp_port = udp_host.strip(), udp_port
        self.sock = None
        self.file = None
        self._closed = False
        try:
            if self.output_path:
                self.output_path.parent.mkdir(parents=True, exist_ok=True)
                self.file = self.output_path.open('a' if append else 'w', encoding='utf-8', newline='\n')
            if udp_enabled:
                self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        except Exception:
            self.close()
            raise

    def send(self, message):
        if self._closed:
            raise RuntimeError('Sender is closed')
        if not isinstance(message, str) or not message:
            raise ValueError('Message must be non-empty text')
        if any(ch in message for ch in ('\r', '\n')):
            raise ValueError('A Syslog message must occupy one line')
        print(message)
        if self.file:
            self.file.write(message + '\n')
            self.file.flush()
        if self.sock:
            self.sock.sendto(message.encode('utf-8'), (self.udp_host, self.udp_port))

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            if self.file and not self.file.closed:
                self.file.close()
        finally:
            if self.sock:
                self.sock.close()

    def __enter__(self):
        if self._closed:
            raise RuntimeError('Sender is closed')
        return self

    def __exit__(self, *args):
        self.close()


# Scenario Orchestrator

class ScenarioOrchestrator:
    def __init__(self, clock, sender, facilities=None):
        self.clock = clock
        self.sender = sender
        self.devices = DeviceManager()
        self.incidents = IncidentManager()
        self.formatter = SyslogFormatter(facilities)
        self.events = []
        self.actions = []
        self._event_number = 0
        self._elapsed = 0
        self._failed = False
        self._running = False

    @property
    def event_count(self):
        return len(self.events)

    def schedule(self, at_seconds, callback):
        if (self._running or self._failed or isinstance(at_seconds, bool)
                or not isinstance(at_seconds, (int, float)) or not isfinite(at_seconds)
                or at_seconds < self._elapsed or not callable(callback)):
            raise ValueError("Invalid scheduling request")
        self.actions.append((float(at_seconds), callback))

    def emit(self, scenario_id, device, vendor, severity, event_type, message, fields=None):
        if not self.incidents.is_active(scenario_id):
            return
        self._event_number += 1
        event = SyslogEvent(f"EVT-{self._event_number:05d}", scenario_id, device, vendor,
                            self.clock.current, severity, event_type, message, {} if fields is None else fields)
        raw = self.formatter.format(event)
        self.events.append(event)
        self.sender.send(raw)


    def change_link(self, scenario_id, endpoints, state):
        # Commit both interface states before any transport side effects.
        if not self.incidents.is_active(scenario_id):
            return
        endpoints = tuple(endpoints)
        # Check formatter inputs before mutating either interface. I/O failure
        # after commit still stops the run; it cannot undo delivered datagrams.
        for device, port, vendor, severity, message in endpoints:
            self.formatter.format(SyslogEvent("preview", scenario_id, device, vendor,
                self.clock.current, severity, "INTERFACE_" + state, message,
                {"interface": port, "state": state}))
        changed = self.devices.set_link_state([(d, p) for d, p, *_ in endpoints], state)
        for device, port, vendor, severity, message in endpoints:
            if (device, port) in changed:
                self.emit(scenario_id, device, vendor, severity, "INTERFACE_" + state,
                          message, {"interface": port, "state": state})

    def run(self, duration_minutes):
        if (isinstance(duration_minutes, bool) or not isinstance(duration_minutes, (int, float))
                or not isfinite(duration_minutes) or duration_minutes < 0):
            raise ValueError("Run duration must be a finite non-negative number")
        end = duration_minutes * 60
        if self._failed or self._running or end < self._elapsed:
            raise ValueError("Invalid run horizon or failed scheduler")
        self._running = True
        try:
            self.actions.sort(key=lambda x: x[0])  # stable ordering at equal timestamps
            while self.actions and self.actions[0][0] <= end:
                at, callback = self.actions.pop(0)
                self.clock.advance(seconds=at - self._elapsed)
                self._elapsed = at
                callback()
            self.clock.advance(seconds=end - self._elapsed)
            self._elapsed = end
        except Exception:
            self._failed = True  # no replay of partially executed actions
            raise
        finally:
            self._running = False


# Combined Scenario

def build_combined_scenario(o, network=None):
    """One timeline; network values originate in the approved YAML."""
    if network is None:
        network = yaml.safe_load((Path(__file__).resolve().parent / 'settings.yaml').read_text(encoding='utf-8'))['network']
    f, r, s1, s2 = (network[k] for k in ('firewall', 'router', 'switch1', 'switch2'))
    fw, rt, sw1, sw2 = (d['hostname'] for d in (f, r, s1, s2))
    fw_port, rt_fw_port = f['interface_to_router'], r['interface_to_firewall']
    rt_sw_port, sw_rt_port = r['interface_to_switch'], s1['uplink_to_router']
    mac_a, mac_b = s1['mac_ports']

    for device, port in [(fw, fw_port), (rt, rt_fw_port), (rt, rt_sw_port),
                         (sw1, sw_rt_port), (sw1, mac_a), (sw1, mac_b), (sw2, s2['interface'])]:
        o.devices.register_interface(device, port)

    o.devices.register_link([(fw, fw_port), (rt, rt_fw_port)])
    o.devices.register_link([(rt, rt_sw_port), (sw1, sw_rt_port)])
    o.mac_locations = {}
    source_mac, vlan = "001a.2b3c.4d5e", 10

    # SC01: explicit simulated policy evaluation, separate from rendering.
    o.denied_sessions = {}
    def sc01_session(sid, srcip="192.168.10.10", dstip="192.168.20.10", dstport=443, proto=6):
        if not o.incidents.is_active("SC01") or sid in o.denied_sessions:
            return
        # Application-level policy model; no inferred physical traffic path.
        if (srcip, dstip, dstport, proto) != ("192.168.10.10", "192.168.20.10", 443, 6):
            return
        fields = {"action":"deny", "sessionid":sid, "policyid":10,
                  "srcip":srcip, "dstip":dstip, "dstport":dstport, "proto":proto}
        o.denied_sessions[sid] = fields.copy()
        o.emit("SC01", fw, "FORTIGATE", 4, "TRAFFIC_DENY", "", fields)
    def sc01_start():
        o.incidents.start("SC01", o.clock.current)
    o.simulate_session = sc01_session

    # SC02 – Interface Flapping: hai dau RT–SW1 thay doi state co doi xung.
    def sc02_start():
        o.incidents.start("SC02", o.clock.current)
        sc02_set("DOWN")
    def sc02_set(state):
        endpoints = [(rt, rt_sw_port, "IOS_XR", 3, ""),
                     (sw1, sw_rt_port, "IOS_XE", 3, "")]
        o.change_link("SC02", endpoints, state)
    def sc02_toggle():
        if o.incidents.is_active("SC02"):
            current = o.devices.get_state(rt, rt_sw_port)
            sc02_set("UP" if current == "DOWN" else "DOWN")
    def sc02_recover():
        sc02_set("UP")
        o.incidents.recover("SC02", o.clock.current)

    # SC03: receive a frame observation, then learn its source MAC.
    # No firmware threshold or aging timer is claimed: this is an application detector.
    def receive_frame(frame):
        if not isinstance(frame, IngressFrame):
            raise TypeError("IngressFrame required")
        if frame.device != sw1 or frame.ingress_port not in (mac_a, mac_b):
            raise ValueError("Frame outside SC03 ports")
        if (frame.source_mac, frame.vlan) != (source_mac, vlan):
            return False  # outside the modeled MAC/VLAN
        if any(o.devices.get_state(sw1, port) != "UP" for port in (mac_a, mac_b)):
            return False
        key = (frame.device, frame.vlan, frame.source_mac)
        old = o.mac_locations.get(key)
        new = frame.ingress_port
        if old == new:
            return False
        o.mac_locations[key] = new
        if old is None or not o.incidents.is_active("SC03"):
            return False  # first learning / normal learning, not an alarm
        o.emit("SC03", sw1, "IOS_XE", 4, "MAC_FLAPPING", "",
               {"mac": frame.source_mac, "vlan": frame.vlan,
                "port_a": old, "port_b": new, "previous_port": old, "learned_port": new})
        return True

    def frame_on(port):
        return receive_frame(IngressFrame(sw1, port, source_mac, vlan))

    def sc03_start():
        o.incidents.start("SC03", o.clock.current)
        frame_on(mac_b)

    o.receive_frame = receive_frame
    def sc03_recover():
        o.incidents.recover("SC03", o.clock.current)

    # Initial normal learning at T0, not an incident or an extra log.
    o.schedule(0, lambda: frame_on(mac_a))

    # SC04 – Link Failure FW–RT: ca hai dau phat log rieng khi state doi.
    def sc04_start():
        o.incidents.start("SC04", o.clock.current)
        sc04_set("DOWN")
    def sc04_set(state):
        o.change_link("SC04", [
            (fw, fw_port, "FORTIGATE", 5, ""),
            (rt, rt_fw_port, "IOS_XR", 3, "")], state)
    def sc04_recover():
        sc04_set("UP")
        o.incidents.recover("SC04", o.clock.current)

    o.schedule(60, sc01_start)
    o.schedule(60, lambda: sc01_session(810001))
    o.schedule(60, lambda: sc01_session(810002))
    o.schedule(150, lambda: sc01_session(810003))
    o.schedule(240, lambda: sc01_session(810004))
    o.schedule(120, sc02_start)
    o.schedule(300, sc02_toggle)
    o.schedule(480, sc02_toggle)
    o.schedule(660, sc02_toggle)
    o.schedule(840, sc02_toggle)
    o.schedule(180, sc03_start)
    o.schedule(420, lambda: frame_on(mac_a))
    o.schedule(540, lambda: frame_on(mac_b))
    o.schedule(780, lambda: frame_on(mac_a))
    o.schedule(240, sc04_start)
    o.schedule(1200, lambda: o.incidents.recover("SC01", o.clock.current))
    o.schedule(1200, sc02_recover)
    o.schedule(1200, sc03_recover)
    o.schedule(1200, sc04_recover)


# Main

def main(argv=None):
    parser = argparse.ArgumentParser(description='VNPT N4.2 Combined Syslog Generator')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--output')
    parser.add_argument('--append', action='store_true')
    parser.add_argument('--udp', action='store_true')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=5514)
    parser.add_argument('--config', type=Path, default=Path(__file__).resolve().parent / 'settings.yaml')
    args = parser.parse_args(argv)
    try:
        if not 1 <= args.port <= 65535 or not args.host.strip():
            raise ValueError('Invalid UDP host/port')
        if args.append and not args.output and not args.dry_run:
            raise ValueError('--append requires --output')
        cfg = yaml.safe_load(args.config.read_text(encoding='utf-8'))
        sim = cfg['simulation']
        if sim['incident_duration_minutes'] != 20:
            raise ValueError('Fixed timeline requires 20 minutes')
        clock = VirtualClock.from_iso(sim['start_time'])
        # The bundled YAML is the approved baseline; custom files may change
        # runtime settings, not the agreed topology.
        baseline = yaml.safe_load((Path(__file__).resolve().parent / 'settings.yaml').read_text(encoding='utf-8'))
        if cfg['network'] != baseline['network']:
            raise ValueError('Fixed topology mismatch')
        facilities = cfg['syslog']['facilities']
        SyslogFormatter(facilities)
        with SyslogSender(None if args.dry_run else args.output,
                          args.udp and not args.dry_run, args.host, args.port, args.append) as sender:
            orchestrator = ScenarioOrchestrator(clock, sender, facilities)
            build_combined_scenario(orchestrator, cfg['network'])
            print('=== VNPT N4.2 | COMBINED SCENARIO ===')
            names = [cfg['network'][key]['hostname'] for key in ('firewall', 'router', 'switch1', 'switch2')]
            print(f'Topology: {" -- ".join(names[:3])}; {names[3]} link unconfirmed')
            print('Fake Time: T+00:00 den T+20:00; khong cho 20 phut thuc.')
            orchestrator.run(sim['incident_duration_minutes'])
            print(f'=== HOAN TAT: {orchestrator.event_count} events; fake time={clock.current.isoformat()} ===')
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        parser.exit(1, f'Error: {exc}\n')

if __name__ == '__main__':
    main()
