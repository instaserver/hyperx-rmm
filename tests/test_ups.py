"""UPS integration (Network UPS Tools): NUT client against a fake upsd, status parsing, alerts, and the shutdown plan's
approval rules (armed only for exactly the plan shown; nothing runs unless armed). No UPS needed."""
import json, os, pathlib, socketserver, sys, tempfile, threading, time, unittest
from unittest import mock
import helpers

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
import hxups  # noqa: E402
import ups_integration as UI  # noqa: E402

VARS = {'ups': {'ups.status': 'OL CHRG', 'battery.charge': '97', 'battery.runtime': '1520', 'ups.load': '23', 'input.voltage': '230.0',
                'device.mfr': 'Example "Power"', 'device.model': 'Smart 1500', 'driver.name': 'usbhid-ups'},
        'rack2': {'ups.status': 'OB DISCHRG LB', 'battery.charge': '18', 'battery.runtime': '240'}}


class FakeUpsd(socketserver.ThreadingTCPServer):
    allow_reuse_address = True; daemon_threads = True

    def __init__(self, vars_, deny=False):
        self.vars = vars_; self.deny = deny; self.seen = []
        super().__init__(('127.0.0.1', 0), Handler)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        srv = self.server
        for raw in self.rfile:
            line = raw.decode().strip(); srv.seen.append(line)
            out = []
            if line == 'LOGOUT': self.wfile.write(b'OK Goodbye\n'); return
            if srv.deny: out = ['ERR ACCESS-DENIED']
            elif line == 'LIST UPS':
                out = ['BEGIN LIST UPS'] + [f'UPS {n} "Description of {n}"' for n in srv.vars] + ['END LIST UPS']
            elif line.startswith('LIST VAR '):
                n = line[9:]
                if n not in srv.vars: out = ['ERR UNKNOWN-UPS']
                else:
                    esc = lambda v: v.replace('\\', '\\\\').replace('"', '\\"')
                    out = [f'BEGIN LIST VAR {n}'] + [f'VAR {n} {k} "{esc(v)}"' for k, v in srv.vars[n].items()] + [f'END LIST VAR {n}']
            else: out = ['ERR UNKNOWN-COMMAND']
            self.wfile.write(('\n'.join(out) + '\n').encode())


class Base(unittest.TestCase):
    def setUp(self):
        d = pathlib.Path(tempfile.mkdtemp())
        for name, val in (('DIR', d), ('FILE', d / 'ups.json'), ('STATE', d / 'ups-state.json')):
            p = mock.patch.object(hxups, name, val); p.start(); self.addCleanup(p.stop)
        UI.MEM.clear(); UI.EVENT_LOG.clear(); UI.RUN['run'] = None; UI.CANCEL.clear()
        self.logged = []; self.notes = []
        UI.CTX.clear(); UI.CTX.update(log=lambda who, m: self.logged.append(m), broker=None, C=None)
        p = mock.patch.object(UI, '_event', side_effect=self._event); p.start(); self.addCleanup(p.stop)

    def _event(self, text, notify=None):
        self.logged.append(text)
        if notify: self.notes.append(notify)

    def upsd(self, vars_=None, deny=False):
        s = FakeUpsd(dict(vars_ or VARS), deny); threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close); self.addCleanup(s.shutdown); return s


class Client(Base):
    def test_list_and_read(self):
        s = self.upsd()
        out = hxups.check(dict(host='127.0.0.1', port=s.server_address[1], ups='ups'))
        st = out['status']
        self.assertEqual(st['label'], 'On line power, charging'); self.assertEqual(st['level'], 'healthy')
        self.assertEqual((st['charge'], st['runtime'], st['load']), (97.0, 1520.0, 23.0))
        self.assertEqual(st['mfr'], 'Example "Power"')  # quoted value unescaped
        self.assertEqual([x['name'] for x in out['available']], ['ups', 'rack2'])
        # read only: never LOGIN, USERNAME, PASSWORD, SET or INSTCMD
        self.assertTrue(all(x.split()[0] in ('LIST', 'LOGOUT') for x in s.seen), s.seen)

    def test_several_ups_need_a_name(self):
        s = self.upsd()
        with self.assertRaisesRegex(hxups.Problem, 'several UPS: ups, rack2'):
            hxups.check(dict(host='127.0.0.1', port=s.server_address[1], ups=''))
        with self.assertRaisesRegex(hxups.Problem, 'no UPS named nope'):
            hxups.check(dict(host='127.0.0.1', port=s.server_address[1], ups='nope'))

    def test_only_ups_is_chosen(self):
        s = self.upsd({'ups': VARS['ups']})
        self.assertEqual(hxups.check(dict(host='127.0.0.1', port=s.server_address[1]))['ups'], 'ups')

    def test_access_denied_is_explained(self):
        s = self.upsd(deny=True)
        with self.assertRaisesRegex(hxups.Problem, 'refused this computer'):
            hxups.check(dict(host='127.0.0.1', port=s.server_address[1], ups='ups'))

    def test_unreachable(self):
        s = self.upsd(); port = s.server_address[1]; s.shutdown(); s.server_close()
        with self.assertRaisesRegex(hxups.Problem, 'Cannot reach the NUT server'):
            hxups.read_ups('127.0.0.1', port, 'ups', timeout=2)

    def test_input_checks(self):
        for bad in ('http://192.0.2.40', '192.0.2.40:3493', 'a b', ''):
            with self.assertRaises(hxups.Problem, msg=bad): hxups.clean_host(bad)
        self.assertEqual(hxups.clean_host('UPS-Server.Example.com'), 'ups-server.example.com')
        self.assertEqual(hxups.clean_host('[2001:db8::1]'), '2001:db8::1')
        with self.assertRaises(hxups.Problem): hxups.clean_port('70000')
        with self.assertRaises(hxups.Problem): hxups.clean_name('ups 1')

    def test_save_is_root_only_file(self):
        s = self.upsd()
        hxups.save('ups01', dict(host='127.0.0.1', port=s.server_address[1], ups='ups'), 'admin')
        self.assertEqual(os.stat(hxups.FILE).st_mode & 0o777, 0o600)
        p = hxups.public()['systems'][0]
        self.assertEqual((p['name'], p['ups'], p['info']['model']), ('UPS01', 'ups', 'Smart 1500'))


class Status(unittest.TestCase):
    def test_levels(self):
        cases = {'OL': ('healthy', False), 'OL CHRG': ('healthy', False), 'OB DISCHRG': ('critical', True), 'OB LB': ('critical', True),
                 'OL RB': ('warning', False), 'OL OVER': ('warning', False), 'FSD OB LB': ('critical', True), '': ('unknown', False), 'OFF': ('critical', False)}
        for flags, (lev, ob) in cases.items():
            st = hxups.parse_status({'ups.status': flags})
            self.assertEqual((st['level'], st['on_battery']), (lev, ob), flags)

    def test_bad_numbers_are_dropped(self):
        st = hxups.parse_status({'ups.status': 'OL', 'battery.charge': '140', 'battery.runtime': 'nan', 'ups.load': 'x'})
        self.assertEqual((st['charge'], st['runtime'], st['load']), (None, None, None))

    def test_due(self):
        ob = hxups.parse_status({'ups.status': 'OB', 'battery.charge': '60', 'battery.runtime': '900'})
        trig = dict(on_battery_seconds=300, charge_below=40, runtime_below=600, low_battery=True)
        self.assertIsNone(hxups.due(trig, ob, 1000, 1100))
        self.assertIn('on battery for 5 min', hxups.due(trig, ob, 1000, 1300))
        low = hxups.parse_status({'ups.status': 'OB', 'battery.charge': '39', 'battery.runtime': '900'})
        self.assertIn('battery charge 39 %', hxups.due(trig, low, 1000, 1001))
        self.assertIn('runtime', hxups.due(trig, hxups.parse_status({'ups.status': 'OB', 'battery.runtime': '500'}), 1000, 1001))
        self.assertIn('low battery', hxups.due(trig, hxups.parse_status({'ups.status': 'OB LB'}), 1000, 1001))
        self.assertIn('FSD', hxups.due({'charge_below': 10}, hxups.parse_status({'ups.status': 'FSD'}), 1000, 1001))
        # never while on line power, whatever the numbers
        self.assertIsNone(hxups.due(trig, hxups.parse_status({'ups.status': 'OL', 'battery.charge': '5', 'battery.runtime': '10'}), 0, 99999))
        self.assertIsNone(hxups.due(trig, None, 0, 99999))


class Alerts(Base):
    def test_transitions(self):
        ol = hxups.parse_status({'ups.status': 'OL'}); ob = hxups.parse_status({'ups.status': 'OB', 'battery.charge': '90'})
        lb = hxups.parse_status({'ups.status': 'OB LB'}); rb = hxups.parse_status({'ups.status': 'OL RB'})
        self.assertEqual([s for _, s in UI.transitions('UPS01', None, ol, 0)], [None])  # monitoring started: logged, no notification
        self.assertEqual([s for _, s in UI.transitions('UPS01', ol, ob, 0)], ['UPS01 is on battery'])
        self.assertEqual([s for _, s in UI.transitions('UPS01', ob, lb, 0)], ['UPS01 battery low'])
        self.assertEqual([s for _, s in UI.transitions('UPS01', lb, ol, 0)], ['UPS01 power restored'])
        self.assertEqual([s for _, s in UI.transitions('UPS01', ol, rb, 0)], ['UPS01 needs a new battery'])
        self.assertEqual(UI.transitions('UPS01', ol, ol, 0), [])

    def test_monitor_round(self):
        s = self.upsd(); port = s.server_address[1]
        hxups.save('UPS01', dict(host='127.0.0.1', port=port, ups='ups'), 'admin')
        UI.poll_once(now=1000)
        live = hxups.live(); self.assertEqual(live['systems']['UPS01']['status']['label'], 'On line power, charging')
        s.vars['ups'] = dict(VARS['ups'], **{'ups.status': 'OB DISCHRG'})
        UI.poll_once(now=1005)
        self.assertIn('UPS01 is on battery', self.notes)
        self.assertEqual(UI.MEM['UPS01']['battery_since'], 1005)
        rows = hxups.dashboard(now=1006)['rows']
        self.assertEqual((rows[0]['name'], rows[0]['level']), ('UPS01', 'critical'))

    def test_unreachable_after_three_failures(self):
        s = self.upsd(); port = s.server_address[1]
        hxups.save('UPS01', dict(host='127.0.0.1', port=port, ups='ups'), 'admin')
        UI.poll_once(now=1)
        boom = mock.Mock(side_effect=hxups.Problem('Cannot reach the NUT server'))
        for i in range(UI.FAILS - 1): UI.poll_once(now=2 + i, read=boom)
        self.assertNotIn('UPS01 unreachable', self.notes)
        UI.poll_once(now=10, read=boom); UI.poll_once(now=11, read=boom)
        self.assertEqual(self.notes.count('UPS01 unreachable'), 1)
        UI.poll_once(now=12)
        self.assertIn('UPS01 reachable again', self.notes)


class Plan(Base):
    KINDS = {'APP01': 'windows', 'FS01': 'linux', 'PVE01': 'linux', 'PVE02': 'linux'}

    def setUp(self):
        super().setUp()
        s = self.upsd(); self.srv = s
        hxups.save('UPS01', dict(host='127.0.0.1', port=s.server_address[1], ups='ups'), 'admin')

    def plan(self, **kw):
        p = dict(ups='UPS01', trigger=dict(charge_below=40, runtime_below=None, on_battery_seconds=None, low_battery=True),
                 steps=[dict(name='Virtual machines', devices=['APP01', 'FS01'], wait=120), dict(name='Proxmox nodes', devices=['PVE01', 'PVE02'], wait=0)])
        p.update(kw); return p

    def test_validation(self):
        with self.assertRaisesRegex(hxups.Problem, 'at least one condition'):
            hxups.clean_plan(self.plan(trigger={}), {'UPS01'}, self.KINDS)
        with self.assertRaisesRegex(hxups.Problem, 'more than one step'):
            hxups.clean_plan(self.plan(steps=[dict(devices=['FS01']), dict(devices=['FS01'])]), {'UPS01'}, self.KINDS)
        with self.assertRaisesRegex(hxups.Problem, 'not an enrolled agent'):
            hxups.clean_plan(self.plan(steps=[dict(devices=['NOPE01'])]), {'UPS01'}, self.KINDS)
        with self.assertRaisesRegex(hxups.Problem, 'Choose the UPS'):
            hxups.clean_plan(self.plan(ups='UPS09'), {'UPS01'}, self.KINDS)
        with self.assertRaisesRegex(hxups.Problem, 'between 5 and 95'):
            hxups.clean_plan(self.plan(trigger=dict(charge_below=2)), {'UPS01'}, self.KINDS)

    def test_arm_approves_exactly_this_plan(self):
        hxups.save_plan(self.plan(), self.KINDS, 'admin')
        p = hxups.plan_public(); self.assertFalse(p['armed'])
        with self.assertRaisesRegex(hxups.Problem, 'changed since you opened it'):
            hxups.arm('0' * 64, 'admin')
        hxups.arm(p['digest'], 'admin'); self.assertTrue(hxups.plan_public()['armed'])
        # saving the same plan again keeps it armed; any change disarms it
        _, disarmed = hxups.save_plan(self.plan(), self.KINDS, 'admin'); self.assertFalse(disarmed); self.assertTrue(hxups.plan_public()['armed'])
        _, disarmed = hxups.save_plan(self.plan(trigger=dict(charge_below=30)), self.KINDS, 'admin')
        self.assertTrue(disarmed); self.assertFalse(hxups.plan_public()['armed'])
        # a hand-edited file cannot arm a different plan either
        hxups.arm(hxups.plan_public()['digest'], 'admin')
        s = hxups.settings(); s['plan']['steps'][0]['devices'].append('PVE02'); hxups._write(s)
        self.assertFalse(hxups.plan_public()['armed'])

    def test_ups_in_use_cannot_be_removed(self):
        hxups.save_plan(self.plan(), self.KINDS, 'admin')
        with self.assertRaisesRegex(hxups.Problem, 'watches UPS01'): hxups.remove('UPS01')

    def go_on_battery(self, charge):
        self.srv.vars['ups'] = {'ups.status': 'OB DISCHRG', 'battery.charge': str(charge)}

    def test_not_armed_only_notifies(self):
        hxups.save_plan(self.plan(), self.KINDS, 'admin')
        started = mock.patch.object(UI, 'start_run').start(); self.addCleanup(mock.patch.stopall)
        UI.poll_once(now=1); self.go_on_battery(35); UI.poll_once(now=2); UI.poll_once(now=3)
        started.assert_not_called()
        self.assertEqual(self.notes.count('shutdown plan needs approval'), 1)  # once per battery event

    def test_armed_runs_once_per_battery_event(self):
        hxups.save_plan(self.plan(), self.KINDS, 'admin'); hxups.arm(hxups.plan_public()['digest'], 'admin')
        started = mock.patch.object(UI, 'start_run').start(); self.addCleanup(mock.patch.stopall)
        UI.poll_once(now=1); self.go_on_battery(60); UI.poll_once(now=2)
        started.assert_not_called()  # on battery, but above the threshold
        self.go_on_battery(35); UI.poll_once(now=3); UI.poll_once(now=4)
        self.assertEqual(started.call_count, 1)
        self.assertIn('UPS01: battery charge 35 %', started.call_args[0][1])

    def test_run_shuts_down_in_order(self):
        hxups.save_plan(self.plan(), self.KINDS, 'admin'); plan = hxups.settings()['plan']
        calls = []

        def broker(req, timeout):
            calls.append((req['host'], req['shell'])); self.assertEqual(req['op'], 'run')
            return {'state': 'success', 'output': 'HXUPS-OK power-off in 10 seconds\n'}
        online = {'APP01': True, 'FS01': True}
        UI.CTX.update(broker=broker, C=type('C', (), {'registered': staticmethod(lambda: self.KINDS)}))
        with mock.patch.object(UI, '_online', side_effect=lambda: {k: False for k in online}):
            with mock.patch.object(UI.threading, 'Thread') as T:
                r = UI.start_run(plan, 'test', 'admin', power_watch=False)
            UI.execute(r, 'admin', sleep=lambda s: None)
        self.assertEqual([h for h, _ in calls[:2]], sorted([h for h, _ in calls[:2]], key=['APP01', 'FS01'].index))
        self.assertEqual({h for h, _ in calls[2:]}, {'PVE01', 'PVE02'})
        self.assertEqual(dict(calls)['APP01'], 'powershell'); self.assertEqual(dict(calls)['FS01'], 'bash')
        self.assertEqual(r['state'], 'finished')
        self.assertEqual(r['steps'][0]['devices']['FS01']['state'], 'off')

    def test_power_back_stops_later_steps(self):
        hxups.save_plan(self.plan(), self.KINDS, 'admin'); plan = hxups.settings()['plan']
        calls = []
        UI.CTX.update(broker=lambda req, t: calls.append(req['host']) or {'output': 'HXUPS-OK'},
                      C=type('C', (), {'registered': staticmethod(lambda: self.KINDS)}))
        UI.MEM['UPS01'] = dict(status=hxups.parse_status({'ups.status': 'OL'}), failures=0)
        with mock.patch.object(UI.threading, 'Thread'): r = UI.start_run(plan, 'test', 'admin')
        with mock.patch.object(UI, '_online', return_value=None): UI.execute(r, 'admin', sleep=lambda s: None)
        self.assertEqual(sorted(calls), ['APP01', 'FS01'])
        self.assertEqual(r['state'], 'stopped')

    def test_failed_device_is_reported(self):
        hxups.save_plan(self.plan(steps=[dict(name='One', devices=['FS01'], wait=0)]), self.KINDS, 'admin'); plan = hxups.settings()['plan']
        UI.CTX.update(broker=lambda req, t: {'output': 'HXUPS-ERR shutdown refused'}, C=type('C', (), {'registered': staticmethod(lambda: self.KINDS)}))
        with mock.patch.object(UI.threading, 'Thread'): r = UI.start_run(plan, 'test', 'admin', power_watch=False)
        UI.execute(r, 'admin', sleep=lambda s: None)
        self.assertEqual(r['state'], 'finished with errors')
        self.assertEqual(r['steps'][0]['devices']['FS01']['message'], 'shutdown refused')
        self.assertIn('shutdown step failed', self.notes)

    def test_web_needs_typed_confirmation(self):
        hxups.save_plan(self.plan(), self.KINDS, 'admin'); d = hxups.plan_public()['digest']
        with self.assertRaisesRegex(hxups.Problem, 'Type ARM'): UI.handle('arm', {'digest': d, 'confirm': 'yes'}, 'admin', self.KINDS)
        with self.assertRaisesRegex(hxups.Problem, 'Type SHUT DOWN'): UI.handle('run', {'digest': d, 'confirm': 'ARM'}, 'admin', self.KINDS)
        UI.handle('arm', {'digest': d, 'confirm': 'ARM'}, 'admin', self.KINDS)
        self.assertTrue(hxups.plan_public()['armed'])
        UI.handle('disarm', {}, 'admin', self.KINDS); self.assertFalse(hxups.plan_public()['armed'])


class Scripts(unittest.TestCase):
    def test_shutdown_commands(self):
        self.assertEqual(hxups.shutdown_script('linux')[0], 'bash'); self.assertEqual(hxups.shutdown_script('windows')[0], 'powershell')
        self.assertIn('systemctl poweroff', hxups.LINUX_SHUTDOWN); self.assertIn('/d u:6:12', hxups.WINDOWS_SHUTDOWN)


if __name__ == '__main__':
    unittest.main()
