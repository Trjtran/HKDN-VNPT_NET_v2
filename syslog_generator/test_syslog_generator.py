import unittest
from datetime import datetime, timezone, timedelta
from syslog_generator import VirtualClock
from syslog_generator import DeviceManager
from syslog_generator import ScenarioOrchestrator
from syslog_generator import build_combined_scenario
import contextlib
import io
import socket
import tempfile
from collections import Counter
from pathlib import Path
from unittest.mock import patch
from syslog_generator import IncidentManager
from syslog_generator import SyslogSender
from syslog_generator import main
import yaml
from syslog_generator import IngressFrame, SyslogEvent


class QuietSender:
    def send(self, message):
        pass

class Tests(unittest.TestCase):
    def test_fake_time_20_minutes(self):
        clock = VirtualClock(datetime(2026, 12, 14, 8, 0, 0, tzinfo=timezone(timedelta(hours=7))))
        clock.advance(minutes=20)
        self.assertEqual(clock.current, datetime(2026, 12, 14, 8, 20, 0, tzinfo=timezone(timedelta(hours=7))))

    def test_no_duplicate_interface_state_log(self):
        dm = DeviceManager()
        dm.register_interface("SW1", "Gi1/0/1")
        self.assertTrue(dm.set_state("SW1", "Gi1/0/1", "DOWN"))
        self.assertFalse(dm.set_state("SW1", "Gi1/0/1", "DOWN"))

    def test_all_four_scenarios_run_in_one_timeline(self):
        clock = VirtualClock(datetime(2026, 12, 14, 8, 0, 0, tzinfo=timezone(timedelta(hours=7))))
        orch = ScenarioOrchestrator(clock, QuietSender())
        build_combined_scenario(orch)
        orch.run(20)
        self.assertEqual({e.scenario_id for e in orch.events}, {"SC01", "SC02", "SC03", "SC04"})
        self.assertEqual(clock.current, datetime(2026, 12, 14, 8, 20, 0, tzinfo=timezone(timedelta(hours=7))))



class Sink:
    def __init__(self): self.messages = []
    def send(self, message): self.messages.append(message)

def build(sender=None, facilities=None):
    o = ScenarioOrchestrator(VirtualClock.from_iso('2026-12-14T08:00:00+07:00'), sender or Sink(), facilities)
    build_combined_scenario(o)
    return o

class Regression(unittest.TestCase):
    def test_clock(self):
        o = build()
        with self.assertRaises(ValueError): o.clock.advance(seconds=-1)
        with self.assertRaises(ValueError): o.clock.advance(seconds=float('nan'))
        with self.assertRaises(ValueError): o.clock.advance(minutes=float('inf'))
        with self.assertRaises(ValueError): VirtualClock.from_iso('2026-12-14T08:00:00')
        self.assertEqual(o.clock.current.isoformat(), '2026-12-14T08:00:00+07:00')

    def test_timeline_and_counts(self):
        o = build(); start = o.clock.current; o.run(20)
        self.assertEqual(Counter(e.scenario_id for e in o.events), {'SC01':4,'SC02':12,'SC03':4,'SC04':4})
        self.assertEqual([(e.timestamp-start).total_seconds() for e in o.events], [60,60,120,120,150,180,240,240,240,300,300,420,480,480,540,660,660,780,840,840,1200,1200,1200,1200])
        self.assertEqual([e.fields['sessionid'] for e in o.events if e.scenario_id=='SC01'], list(range(810001,810005)))
        self.assertEqual([e.fields['learned_port'][-2:] for e in o.events if e.scenario_id=='SC03'], ['48','47','48','47'])

    def test_scheduler(self):
        o = build(); o.run(5); o.run(20); o.run(25)
        self.assertEqual(o.event_count,24)
        self.assertEqual(o.clock.current.minute,25)
        with self.assertRaises(ValueError): o.run(20)
        with self.assertRaises(ValueError): o.schedule(-1,lambda:None)
        o.emit('SC01','FG-EDGE-01','FORTIGATE',4,'TRAFFIC_DENY','late')
        self.assertEqual(o.event_count,24)

    def test_interface_validation(self):
        d=DeviceManager(); d.register_interface('a','p')
        with self.assertRaises(KeyError): d.set_state('a','q','DOWN')
        with self.assertRaises(ValueError): d.set_state('a','p','bad')
        with self.assertRaises(KeyError): d.set_link_state([('a','p'),('a','q')],'DOWN')
        self.assertEqual(d.get_state('a','p'),'UP')

    def test_state_and_recovery(self):
        o=build()
        for minute in range(21):
            o.run(minute)
            expected=set()
            if 2<=minute<5 or 8<=minute<11 or 14<=minute<20:
                expected.update([('RTR-CORE-01','TenGigE0/0/0/1'),('SW-ACC-01','TenGigabitEthernet1/1/1')])
            if 4<=minute<20:
                expected.update([('FG-EDGE-01','port2'),('RTR-CORE-01','TenGigE0/0/0/0')])
            self.assertEqual({k for k,v in o.devices.interfaces.items() if v=='DOWN'},expected)
        self.assertEqual(len(o.devices.interfaces),7)
        self.assertTrue(all(i['status']=='RECOVERED' and i['recovered_at']==o.clock.current for i in o.incidents.incidents.values()))

    def test_incident_lifecycle(self):
        i=IncidentManager(); o=build(); t=o.clock.current; i.start('x',t)
        with self.assertRaises(ValueError): i.start('x',t)
        from datetime import timedelta
        with self.assertRaises(ValueError): i.recover('x',t-timedelta(seconds=1))
        i.recover('x',t)
        with self.assertRaises(ValueError): i.recover('x',t)
        with self.assertRaises(ValueError): i.start('x',t)

    def test_link_consistent_on_send_failure(self):
        o=build(); o.run(1)
        with patch.object(o.sender,'send',side_effect=OSError('test')):
            with self.assertRaises(OSError): o.run(2)
        self.assertEqual(o.devices.get_state('RTR-CORE-01','TenGigE0/0/0/1'),'DOWN')
        self.assertEqual(o.devices.get_state('SW-ACC-01','TenGigabitEthernet1/1/1'),'DOWN')
        with self.assertRaises(ValueError): o.run(20)

    def test_formatter(self):
        o=build(facilities={'FORTIGATE':16,'IOS_XR':17,'IOS_XE':18}); o.run(20)
        for e,raw in zip(o.events,o.sender.messages):
            self.assertTrue(raw.startswith(f'<{o.formatter.facilities[e.vendor]*8+e.severity}>1 {e.timestamp.isoformat()} {e.device} '))
            if e.vendor=='IOS_XR': self.assertIn('%PKT_INFRA-LINK-3-UPDOWN:',raw)
            if e.vendor=='IOS_XE': self.assertIn('%SW_MATM-4-MACFLAP_NOTIF:' if e.scenario_id=='SC03' else '%LINK-3-UPDOWN:',raw)
            if e.scenario_id=='SC04' and e.vendor=='FORTIGATE': self.assertIn('logid="0100020090"',raw)
            self.assertNotIn(e.event_id,raw)

    def test_dry_run(self):
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stdout(io.StringIO()) as out:
            path=Path(td)/'out.log'; path.write_text('keep')
            with patch('syslog_generator.socket.socket') as sock:
                main(['--dry-run','--udp','--output',str(path)])
                sock.assert_not_called()
            self.assertEqual(path.read_text(),'keep')
            self.assertEqual(sum(line.startswith('<') for line in out.getvalue().splitlines()),24)

    def test_sender_rejects_invalid_or_closed_message(self):
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stdout(io.StringIO()):
            sender = SyslogSender(Path(td) / 'out.log')
            with self.assertRaises(ValueError): sender.send('two\nlines')
            sender.close()
            sender.close()  # close is safe to call more than once
            with self.assertRaises(RuntimeError): sender.send('late')

    def test_file_modes(self):
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stdout(io.StringIO()):
            path=Path(td)/'out.log'; path.write_text('old\n')
            with SyslogSender(path,append=True) as s: s.send('new')
            self.assertEqual(path.read_text(),'old\nnew\n')
            self.assertTrue(s.file.closed)
            with SyslogSender(path) as s: s.send('fresh')
            self.assertEqual(path.read_text(),'fresh\n')

    def test_udp_file(self):
        with tempfile.TemporaryDirectory() as td, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as listener, contextlib.redirect_stdout(io.StringIO()):
            listener.bind(('127.0.0.1',0)); listener.settimeout(2)
            path=Path(td)/'out.log'
            with SyslogSender(path,True,'127.0.0.1',listener.getsockname()[1]) as s:
                o=build(s); o.run(20)
            received=[listener.recvfrom(65535)[0].decode() for _ in range(24)]
            self.assertEqual(received,path.read_text().splitlines())
            self.assertEqual(s.sock.fileno(),-1)


class EventDriven(unittest.TestCase):
    def test_session_policy_and_duplicates(self):
        o=build(); o.run(1)
        self.assertEqual(len(o.denied_sessions),2)
        n=o.event_count
        o.simulate_session(810001)
        o.simulate_session(999, dstport=80)
        self.assertEqual(o.event_count,n)
        self.assertNotIn(999,o.denied_sessions)
        o.run(20); n=o.event_count
        o.simulate_session(999)
        self.assertEqual(o.event_count,n)

    def test_mac_observation_no_move_or_down(self):
        o = build()
        o.run(3)
        a, b = 'GigabitEthernet1/0/47', 'GigabitEthernet1/0/48'
        n = o.event_count

        o.receive_frame(IngressFrame("SW-ACC-01", b, "001a.2b3c.4d5e", 10))
        self.assertEqual(o.event_count, n)

        o.devices.set_state('SW-ACC-01', a, 'DOWN')
        o.receive_frame(IngressFrame("SW-ACC-01", a, "001a.2b3c.4d5e", 10))
        self.assertEqual(o.event_count, n)

        o.devices.set_state('SW-ACC-01', a, 'UP')
        o.run(20)
        n = o.event_count

        o.receive_frame(IngressFrame("SW-ACC-01", b, "001a.2b3c.4d5e", 10))
        self.assertEqual(o.event_count, n)

    def test_unsupported_vendor_event(self):
        o=build()
        for vendor in ('IOS_XR','IOS_XE','FORTIGATE'):
            event=SyslogEvent('id','SC01','host',vendor,o.clock.current,3,'UNKNOWN','x',{})
            with self.assertRaises(ValueError): o.formatter.format(event)
        bad = SyslogEvent('id','SC01','FG','FORTIGATE',o.clock.current,4,'TRAFFIC_DENY','',
                          {'action':'deny','sessionid':1,'policyid':1,'srcip':'bad ip',
                           'dstip':'192.0.2.1','dstport':443,'proto':6})
        with self.assertRaises(ValueError): o.formatter.format(bad)

    def test_simulated_header_and_documented_ids(self):
        o=build(); o.run(20)
        for e,raw in zip(o.events,o.sender.messages):
            self.assertIn(' syslog-sim - - - ',raw)
            if e.vendor=='FORTIGATE': self.assertIn('logid="0000000003"' if e.scenario_id=='SC01' else 'logid="0100020090"',raw)


class FinalRegression(unittest.TestCase):
    def test_event_and_frame_validation(self):
        o = build()
        with self.assertRaises(ValueError):
            SyslogEvent('x', 'SC01', 'FG', 'FORTIGATE', o.clock.current, True, 'X', '', {})
        with self.assertRaises(ValueError):
            IngressFrame('SW-ACC-01', 'Gi1/0/47', 'not-a-mac', 10)
        with self.assertRaises(ValueError):
            IngressFrame('SW-ACC-01', 'Gi1/0/47', '001a.2b3c.4d5e', 4095)

    def test_initial_frame_learning_and_move(self):
        o = build()
        key = ('SW-ACC-01', 10, '001a.2b3c.4d5e')
        a, b = 'GigabitEthernet1/0/47', 'GigabitEthernet1/0/48'
        self.assertEqual(o.mac_locations, {})
        o.run(0)
        self.assertEqual(o.mac_locations[key], a)
        self.assertEqual(o.event_count, 0)
        o.run(3)
        self.assertEqual(o.mac_locations[key], b)
        n = o.event_count
        self.assertFalse(o.receive_frame(IngressFrame(key[0], b, key[2], 10)))
        self.assertFalse(o.receive_frame(IngressFrame(key[0], a, key[2], 11)))
        with self.assertRaises(ValueError):
            o.receive_frame(IngressFrame(key[0], 'bad', key[2], 10))
        self.assertEqual(o.event_count, n)
        self.assertEqual(o.mac_locations[key], b)
        self.assertTrue(o.receive_frame(IngressFrame(key[0], a, key[2], 10)))
        self.assertEqual(o.mac_locations[key], a)
        self.assertEqual(o.event_count, n+1)

    def test_no_alarm_for_first_learning_during_incident(self):
        o = build(); o.run(3); o.mac_locations.clear(); n = o.event_count
        self.assertFalse(o.receive_frame(IngressFrame('SW-ACC-01', 'GigabitEthernet1/0/47', '001a.2b3c.4d5e', 10)))
        self.assertEqual(o.event_count, n)

    def test_registered_links_only(self):
        o = build(); d = o.devices
        self.assertEqual(len(d.links), 2)
        self.assertFalse(any(k[0]=='SW-ACC-02' for link in d.links for k in link))
        with self.assertRaises(ValueError):
            d.set_state('FG-EDGE-01','port2','DOWN')
        with self.assertRaises(ValueError):
            d.set_link_state([('FG-EDGE-01','port2'), ('SW-ACC-02','GigabitEthernet1/0/47')], 'DOWN')
        self.assertTrue(all(v=='UP' for v in d.interfaces.values()))

    def test_bad_formatter_does_not_mutate_link(self):
        o = build(); o.run(1); o.incidents.start('SC04', o.clock.current)
        with self.assertRaises(ValueError):
            o.change_link('SC04', [('FG-EDGE-01','port2','FORTIGATE',5,''), ('RTR-CORE-01','TenGigE0/0/0/0','IOS_XR',6,'')], 'DOWN')
        self.assertTrue(all(v=='UP' for v in o.devices.interfaces.values()))

    def test_link_fields_and_evidence(self):
        o = build(); o.run(20)
        for e, raw in zip(o.events, o.sender.messages):
            self.assertEqual(e.verification_status, 'SIMULATED')
            if e.vendor=='FORTIGATE' and e.scenario_id=='SC04':
                self.assertEqual(e.severity,5)
                self.assertIn('type="event" subtype="system" level="notice" intf="port2"',raw)
                self.assertIn('status="'+e.fields['state'].lower()+'"',raw)
                self.assertIn('logid="0100020090"',raw)
        e = SyslogEvent('x','SC04','FG-EDGE-01','FORTIGATE',o.clock.current,5,'INTERFACE_UP','',{'interface':'port2','state':'DOWN'})
        with self.assertRaises(ValueError): o.formatter.format(e)

    def test_custom_config_rejects_topology_change_without_file_side_effect(self):
        cfg = yaml.safe_load(Path(__file__).resolve().with_name('settings.yaml').read_text())
        cfg['network']['switch2']['interface'] = 'Gi0/99'
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stderr(io.StringIO()):
            config = Path(td)/'config.yaml'; config.write_text(yaml.safe_dump(cfg))
            out = Path(td)/'out.log'
            with self.assertRaises(SystemExit) as cm: main(['--config',str(config),'--output',str(out)])
            self.assertEqual(cm.exception.code,1)
            self.assertFalse(out.exists())

if __name__ == "__main__":
    unittest.main()
