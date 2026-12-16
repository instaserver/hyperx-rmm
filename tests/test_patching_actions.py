"""Custom Patching Actions: validation, gates, carried state and the Patch Center restart flow (no devices needed)."""
import contextlib, json, pathlib, sqlite3, tempfile, threading, time, types, unittest
from unittest import mock
import helpers

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
import patching_actions as PA  # noqa: E402

KINDS = {'APP01': 'linux', 'APP02': 'linux', 'WIN01': 'windows'}
SCRIPTS = {'0123456789abcdef': {'name': 'Drain app', 'shell': 'bash'}, 'fedcba9876543210': {'name': 'Flush cache', 'shell': 'powershell'}}


def action(**kw):
    d = dict(name='App servers', devices=['APP01'], before=[{'type': 'service', 'op': 'stop', 'name': 'nginx.service'}],
             after=[{'type': 'wait_device'}, {'type': 'tcp_port', 'port': 22}, {'type': 'service', 'op': 'start', 'name': 'nginx.service'}])
    d.update(kw); return d


class Validation(unittest.TestCase):
    def test_valid_action_gets_defaults(self):
        a = PA.clean_action(action(), KINDS, SCRIPTS)
        self.assertEqual(a['devices'], ['APP01'])
        self.assertEqual(a['before'][0], dict(type='service', device='', timeout=5, name='nginx.service', op='stop'))
        self.assertEqual(a['after'][1]['timeout'], 5)
        self.assertTrue(a['after'][2]['only_if_was_running'])

    def test_rejections(self):
        cases = [
            (action(name=''), 'Name'),
            (action(devices=[]), 'at least one device'),
            (action(devices=['NOPE01']), 'not an enrolled'),
            (action(before=[], after=[]), 'at least one step'),
            (action(before=[{'type': 'service', 'op': 'stop', 'name': 'sshd.service'}]), 'SSH'),
            (action(before=[{'type': 'service', 'op': 'stop', 'name': 'hxagent.service'}]), 'agent'),
            (action(before=[{'type': 'service', 'op': 'stop', 'name': 'a b'}]), 'invalid service'),
            (action(before=[{'type': 'tcp_port', 'port': 70000}]), 'port'),
            (action(before=[{'type': 'tcp_port', 'port': 22, 'address': 'bad host!'}]), 'invalid address'),
            (action(before=[{'type': 'pause', 'minutes': 0}]), 'Pause'),
            (action(before=[{'type': 'wait_device', 'timeout': 99}]), 'time limit'),
            (action(before=[{'type': 'rm', 'path': '/'}]), 'Unknown step'),
            (action(before=[{'type': 'mount', 'path': '/mnt/../etc'}]), 'absolute path'),
            (action(before=[{'type': 'mount', 'path': '/mnt/media', 'device': 'WIN01'}]), 'Linux'),
            # "This device" covers a Windows device too: a mount check cannot run there.
            (action(devices=['APP01', 'WIN01'], before=[{'type': 'mount', 'path': '/mnt/media'}]), 'other devices'),
            (action(before=[{'type': 'script', 'script': '0123456789abcdef', 'device': 'WIN01'}]), 'Bash script'),
            (action(before=[{'type': 'script', 'script': 'aaaaaaaaaaaaaaaa'}]), 'no longer exists'),
            (action(before=[{'type': 'wait_device', 'device': 'GHOST'}]), 'not an enrolled'),
        ]
        for d, text in cases:
            with self.subTest(text=text), self.assertRaises(PA.Invalid) as e:
                PA.clean_action(d, KINDS, SCRIPTS)
            self.assertIn(text.lower(), str(e.exception).lower())

    def test_script_step_needs_the_library(self):
        with self.assertRaisesRegex(PA.Invalid, 'cannot be reached'):
            PA.clean_action(action(before=[{'type': 'script', 'script': '0123456789abcdef'}]), KINDS, None)
        a = PA.clean_action(action(before=[{'type': 'script', 'script': '0123456789abcdef'}]), KINDS, SCRIPTS)
        self.assertEqual(a['before'][0]['script_name'], 'Drain app')

    def test_plan_resolves_this_device(self):
        steps = PA.plan(PA.clean_action(action(), KINDS, SCRIPTS), 'APP01')
        self.assertEqual([s['device'] for s in steps], ['APP01'] * 4)
        self.assertEqual(steps[0]['label'], 'Stop service nginx.service on APP01')
        self.assertEqual([s['phase'] for s in steps], ['before', 'after', 'after', 'after'])

    def test_generated_scripts_quote_names(self):
        b = PA.service_script('linux', 'web-1.service', 'stop')
        self.assertIn("u='web-1.service'", b); self.assertIn('HXSTATE was_active=', b)
        w = PA.service_script('windows', 'Spooler', 'start')
        self.assertIn("$n='Spooler'", w); self.assertIn('Start-Service', w)
        m = PA.mount_script('/mnt/media', 'fs01.example.com', 300)
        self.assertIn("p='/mnt/media'", m); self.assertIn("want='fs01.example.com'", m); self.assertIn('+ 300', m)


class FakeBroker:
    """Answers step scripts like the Remote broker would; records what ran."""
    def __init__(self, fail=(), running=True):
        self.calls = []; self.fail = set(fail); self.running = running

    def __call__(self, req, timeout):
        self.calls.append(req)
        name = req.get('name') or req.get('script')
        if any(f in name for f in self.fail): return {'state': 'failed', 'code': 1, 'output': 'boom\n'}
        out = (f'HXSTATE was_active={int(self.running)}\n' if 'stop' in name else '') + 'ok\n'
        return {'state': 'success', 'code': 0, 'output': out}


def ctx(broker, ready=lambda h: True, port_open=True):
    def connect(addr, t):
        if not port_open: raise ConnectionRefusedError()
        return contextlib.nullcontext()
    now = [0.0]
    def sleep(s): now[0] += s
    return PA.Context('APP01', KINDS, ready, broker_call=broker, sleep=sleep, connect=connect, address=lambda h: h.lower() + '.example.com', clock=lambda: now[0])


class Gates(unittest.TestCase):
    def steps(self, **kw):
        return PA.plan(PA.clean_action(action(**kw), KINDS, SCRIPTS), 'APP01')

    def test_before_stops_at_first_failure(self):
        steps = self.steps(before=[{'type': 'service', 'op': 'stop', 'name': 'a.service'}, {'type': 'service', 'op': 'stop', 'name': 'b.service'},
                                   {'type': 'pause', 'minutes': 1}])
        b = FakeBroker(fail=['stop b.service']); saves = []
        ok, _ = PA.run_phase(steps, 'before', ctx(b), {}, 'App', lambda s, v: saves.append(1))
        self.assertFalse(ok)
        self.assertEqual([s['state'] for s in steps if s['phase'] == 'before'], ['passed', 'failed', 'skipped'])
        self.assertEqual(steps[1]['message'], 'exit 1: boom')
        self.assertTrue(saves)

    def test_after_runs_every_step(self):
        steps = self.steps(after=[{'type': 'tcp_port', 'port': 445, 'address': 'fs01.example.com', 'timeout': 1},
                                  {'type': 'service', 'op': 'start', 'name': 'nginx.service', 'only_if_was_running': False}])
        b = FakeBroker()
        ok, _ = PA.run_phase(steps, 'after', ctx(b, port_open=False), {}, 'App', lambda s, v: None)
        self.assertFalse(ok)
        self.assertEqual([s['state'] for s in steps if s['phase'] == 'after'], ['failed', 'passed'])
        self.assertIn('fs01.example.com:445 did not answer', steps[1]['message'])

    def test_service_state_is_carried(self):
        for running, want in ((True, 'passed'), (False, 'skipped')):
            with self.subTest(running=running):
                steps = self.steps(after=[{'type': 'service', 'op': 'start', 'name': 'nginx.service'}])
                b = FakeBroker(running=running); v = {}
                PA.run_phase(steps, 'before', ctx(b), v, 'App', lambda s, x: None)
                self.assertEqual(v, {'service:APP01:nginx.service': running})
                PA.run_phase(steps, 'after', ctx(b), v, 'App', lambda s, x: None)
                self.assertEqual(steps[-1]['state'], want)

    def test_tcp_default_address_and_wait_device(self):
        steps = self.steps(before=[{'type': 'tcp_port', 'port': 22}], after=[{'type': 'wait_device', 'timeout': 1}])
        PA.run_phase(steps, 'before', ctx(FakeBroker()), {}, 'App', lambda s, v: None)
        self.assertEqual(steps[0]['message'], 'app01.example.com:22 answers')
        PA.run_phase(steps, 'after', ctx(FakeBroker(), ready=lambda h: False), {}, 'App', lambda s, v: None)
        self.assertEqual(steps[1]['state'], 'failed')

    def test_broker_errors_fail_the_step(self):
        def down(req, t): raise PA.BrokerError('The Remote service (hxremote-native) is not running')
        steps = self.steps()
        ok, _ = PA.run_phase(steps, 'before', ctx(down), {}, 'App', lambda s, v: None)
        self.assertFalse(ok); self.assertIn('not running', steps[0]['message'])

    def test_broker_socket_roundtrip(self):
        import socket, os
        d = tempfile.mkdtemp(); path = os.path.join(d, 's.sock')
        srv = socket.socket(socket.AF_UNIX); srv.bind(path); srv.listen(1); self.addCleanup(srv.close)
        def serve():
            c, _ = srv.accept(); req = json.loads(c.makefile().readline())
            c.sendall(json.dumps({'scripts': [{'id': '0123456789abcdef', 'name': 'Drain app', 'shell': 'bash'}]} if req['op'] == 'scripts' else {'error': 'nope'}).encode() + b'\n'); c.close()
        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(PA.library_scripts(path), {'0123456789abcdef': {'name': 'Drain app', 'shell': 'bash'}})
        self.assertIsNone(PA.library_scripts(os.path.join(d, 'missing.sock')))


# ---------------------------------------------------------------------------------------------- Patch Center flow
def fake_command(root):
    C = types.SimpleNamespace()
    C.ROOT = root; C.LOCK = threading.RLock(); C.WAKE = threading.Condition(C.LOCK); C.NAME = PA.HOST
    C.CHANNEL_VERSIONS = {('APP01', 'linux'): '1.9.1', ('APP02', 'linux'): '1.9.1'}
    C.fleet = lambda: [dict(name=n, kind='linux', version='1.9.1', online=True, channel=True) for n in ('APP01', 'APP02')]
    C.registered = lambda: {'APP01': 'linux', 'APP02': 'linux'}
    C.available = lambda: True; C.clean = lambda c, now: None; C.APP = root

    @contextlib.contextmanager
    def cdb():
        c = sqlite3.connect(root / 'jobs.sqlite3', isolation_level=None); c.row_factory = sqlite3.Row
        c.execute('CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,host TEXT,kind TEXT,action TEXT,created REAL,expires REAL,actor TEXT,state TEXT,issued REAL,finished REAL,result TEXT)')
        try: yield c
        finally: c.close()
    C.db = cdb
    return C


class Flow(unittest.TestCase):
    def setUp(self):
        import importlib, sys
        sys.modules.pop('patch_center', None)
        self.pc = importlib.import_module('patch_center')
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.pc.C = fake_command(self.root); self.pc.setup(self.root / 'patches.sqlite3')
        # Phases run inline instead of in a thread.
        self.spawn = mock.patch.object(self.pc, 'spawn', side_effect=lambda fn, rid, *a: fn(rid, *a) or True); self.spawn.start()
        self.sent = []
        self.notify = mock.patch.object(self.pc, 'notify_action', side_effect=self.sent.append); self.notify.start()

    def tearDown(self):
        mock.patch.stopall()

    def save(self, a):
        with mock.patch.object(PA, 'library_scripts', return_value=SCRIPTS):
            return self.pc.api('action', dict(action=a), 'admin @ 192.0.2.10', time.time())['id']

    def step(self, n=1):
        for _ in range(n):
            with self.pc.PLOCK, self.pc.db() as c:
                hs, _ = self.pc.hosts()
                for run in c.execute('SELECT * FROM runs WHERE state NOT IN (%s)' % ','.join('?' * len(self.pc.FINAL)), self.pc.FINAL).fetchall():
                    self.pc.advance(c, run, hs, time.time())

    def reply(self, purpose, data, state='completed'):
        with self.pc.PLOCK, self.pc.db() as c:
            job = c.execute('SELECT * FROM pcjobs').fetchone(); self.assertIsNotNone(job); self.assertEqual(job['purpose'], purpose)
            c.execute('DELETE FROM pcjobs WHERE job=?', (job['job'],))
            with self.pc.C.db() as cc: cc.execute("UPDATE jobs SET state='completed' WHERE id=?", (job['job'],))
            self.pc.handle_job(c, job, {'state': state, 'result': json.dumps(data)}, time.time())

    def run_row(self, rid):
        with self.pc.db() as c: return c.execute('SELECT * FROM runs WHERE id=?', (rid,)).fetchone(), self.pc.arun(c, rid)

    def restart(self, rid):
        """sending -> rebooting -> back with a newer boot time -> after steps."""
        self.step(); self.reply('reboot', {'reboot': 'scheduled', 'boot_epoch': 1000, 'delay_seconds': 10})
        with self.pc.db() as c: c.execute('UPDATE runs SET last_poll=0 WHERE id=?', (rid,))
        self.step(); self.reply('status', {'boot_epoch': 2000, 'running': False, 'reboot_pending': False})
        self.step()

    def test_restart_runs_before_restart_after(self):
        self.save(action())
        b = FakeBroker()
        with mock.patch.object(PA, 'broker', side_effect=lambda req, t, path=None: b(req, t)), \
             mock.patch('socket.create_connection', return_value=contextlib.nullcontext()):
            rid = self.pc.api('reboot', dict(host='APP01', confirm=True), 'admin', time.time())['runs'][0]
            self.step()
            run, ar = self.run_row(rid); self.assertEqual(run['state'], 'stopping_services'); self.assertEqual(ar['phase'], 'waiting')
            self.step()
            run, ar = self.run_row(rid); self.assertEqual(run['state'], 'sending'); self.assertEqual(ar['phase'], 'ready')
            with self.pc.db() as c: self.assertEqual(self.pc.wire_for(c, run), f'patch_reboot:{rid}')
            self.restart(rid)
        run, ar = self.run_row(rid)
        self.assertEqual(run['state'], 'succeeded'); self.assertIn('after-restart steps passed', self.pc_events()[-1])
        self.assertEqual((ar['phase'], ar['result'], ar['attention']), ('done', 'passed', 0))
        self.assertEqual([s['state'] for s in ar['steps']], ['passed'] * 4)
        self.assertEqual([c['name'] for c in b.calls], ['Patching action: stop nginx.service', 'Patching action: start nginx.service'])
        self.assertEqual(self.sent, [])

    def test_status_check_lost_in_the_shutdown_is_asked_again(self):
        """A status job handed to the agent just before it went down is dropped after STATUS_LOST, not 2 minutes."""
        with mock.patch.object(self.pc, 'action_of', return_value=None):
            rid = self.pc.api('reboot', dict(host='APP01', confirm=True), 'admin', time.time())['runs'][0]
            for _ in range(3):
                with self.pc.db() as c:
                    if c.execute('SELECT 1 FROM pcjobs').fetchone(): break
                self.step()
            self.reply('reboot', {'reboot': 'scheduled', 'boot_epoch': 1000, 'delay_seconds': 10})
            run, _ = self.run_row(rid); self.assertGreater(run['last_poll'], time.time())  # no check while the restart is pending
            with self.pc.db() as c: c.execute('UPDATE runs SET last_poll=0 WHERE id=?', (rid,))
            self.step()
            with self.pc.db() as c: job = c.execute('SELECT job FROM pcjobs').fetchone()['job']
            with self.pc.C.db() as cc: cc.execute("UPDATE jobs SET state='dispatched',issued=? WHERE id=?", (time.time() - self.pc.STATUS_LOST - 1, job))
            with self.pc.db() as c: c.execute('UPDATE runs SET last_poll=? WHERE id=?', (time.time() - self.pc.STATUS_LOST - 1, rid))  # as it was then
            with mock.patch.object(self.pc, 'schedule'): self.pc.tick()
            with self.pc.C.db() as cc: self.assertEqual(cc.execute('SELECT state FROM jobs WHERE id=?', (job,)).fetchone()[0], 'unknown')
            with self.pc.db() as c:
                c.execute("DELETE FROM pcjobs WHERE purpose!='status'")  # tick() may also have queued its routine scan
                self.assertNotEqual(c.execute('SELECT job FROM pcjobs').fetchone()['job'], job)  # asked again at once
            self.reply('status', {'boot_epoch': 2000, 'running': False, 'reboot_pending': False})
        run, _ = self.run_row(rid); self.assertEqual(run['state'], 'succeeded')

    def test_before_failure_means_no_restart_and_undo(self):
        self.save(action(before=[{'type': 'service', 'op': 'stop', 'name': 'a.service'}, {'type': 'service', 'op': 'stop', 'name': 'b.service'}],
                         after=[{'type': 'service', 'op': 'start', 'name': 'a.service'}]))
        b = FakeBroker(fail=['stop b.service'])
        with mock.patch.object(PA, 'broker', side_effect=lambda req, t, path=None: b(req, t)):
            rid = self.pc.api('reboot', dict(host='APP01', confirm=True), 'admin', time.time())['runs'][0]
            self.step(3)
        run, ar = self.run_row(rid)
        self.assertEqual(run['state'], 'failed'); self.assertIn('Not restarted', run['error'] if run['error'].startswith('Not') else 'Not restarted' + run['error'])
        with self.pc.db() as c: self.assertFalse(c.execute("SELECT 1 FROM pcjobs WHERE purpose='reboot'").fetchone())
        self.assertEqual([s['state'] for s in ar['steps']], ['passed', 'failed', 'passed'])  # a.service started again
        self.assertEqual(ar['result'], 'failed'); self.assertEqual(self.sent, [rid])

    def test_first_step_failure_changes_nothing(self):
        self.save(action())
        b = FakeBroker(fail=['stop nginx'])
        with mock.patch.object(PA, 'broker', side_effect=lambda req, t, path=None: b(req, t)):
            rid = self.pc.api('reboot', dict(host='APP01', confirm=True), 'admin', time.time())['runs'][0]
            self.step(3)
        run, ar = self.run_row(rid)
        self.assertEqual(run['state'], 'failed')
        self.assertEqual([s['state'] for s in ar['steps']], ['failed', 'pending', 'pending', 'pending'])
        self.assertEqual(len(b.calls), 1); self.assertEqual(self.sent, [rid])

    def test_after_failure_fails_run_blocks_next_and_retry(self):
        self.save(action(after=[{'type': 'service', 'op': 'start', 'name': 'nginx.service'}, {'type': 'service', 'op': 'start', 'name': 'php.service', 'only_if_was_running': False}]))
        b = FakeBroker(fail=['start nginx'])
        with mock.patch.object(PA, 'broker', side_effect=lambda req, t, path=None: b(req, t)):
            rid = self.pc.api('reboot', dict(host='APP01', confirm=True), 'admin', time.time())['runs'][0]
            self.step(2); self.restart(rid)
            run, ar = self.run_row(rid)
            self.assertEqual(run['state'], 'failed'); self.assertEqual([s['state'] for s in ar['steps']], ['passed', 'failed', 'passed'])
            self.assertTrue(ar['attention']); self.assertEqual(self.sent, [rid])
            # The next restart of that host waits until the failed steps are dealt with.
            rid2 = self.pc.api('reboot', dict(host='APP01', confirm=True), 'admin', time.time())['runs'][0]
            self.step(2)
            run2, _ = self.run_row(rid2); self.assertEqual(run2['state'], 'stopping_services'); self.assertIn('failed', run2['error'])
            b.fail.clear()
            self.pc.api('action_retry', dict(run=rid), 'admin', time.time())
            run, ar = self.run_row(rid); self.assertFalse(ar['attention']); self.assertEqual(ar['result'], 'passed')
            self.step()
            run2, _ = self.run_row(rid2); self.assertEqual(run2['state'], 'sending')

    def test_refused_restart_still_runs_after_steps_and_notifies(self):
        self.save(action())
        b = FakeBroker()
        with mock.patch.object(PA, 'broker', side_effect=lambda req, t, path=None: b(req, t)), \
             mock.patch('socket.create_connection', return_value=contextlib.nullcontext()):
            rid = self.pc.api('reboot', dict(host='APP01', confirm=True), 'admin', time.time())['runs'][0]
            self.step(3); self.reply('reboot', {'stage': 'execute', 'error': 'RuntimeError'}, state='failed'); self.step()
        run, ar = self.run_row(rid)
        self.assertEqual(run['state'], 'failed'); self.assertEqual([s['state'] for s in ar['steps']], ['passed'] * 4)
        self.assertEqual(ar['result'], 'failed'); self.assertIn('agent refused', ar['error']); self.assertEqual(self.sent, [rid])

    def test_install_needing_restart_uses_the_action(self):
        self.save(action())
        with self.pc.db() as c:
            rid = self.pc.new_run(c, 'install', 'APP01', None, 'admin', 'manual', 'if_required', ['a' * 32], time.time() + 3600)
            self.assertTrue(self.pc.wire_for(c, c.execute('SELECT * FROM runs WHERE id=?', (rid,)).fetchone()).startswith(f'patch_install:{rid}:r0:'))
            c.execute("UPDATE runs SET state='installing',last_poll=0 WHERE id=?", (rid,))
        self.step()
        self.reply('status', {'boot_epoch': 500, 'last': {'deployment': rid, 'state': 'succeeded', 'reboot_required': True, 'results': [{'id': 'a' * 32, 'result': 'succeeded'}]}})
        run, ar = self.run_row(rid)
        self.assertEqual(run['state'], 'stopping_services'); self.assertEqual(ar['meta']['install']['summary'], '1 installed')

    def test_cancel_while_waiting_and_one_action_per_device(self):
        self.save(action())
        with self.assertRaisesRegex(self.pc.Error, 'One action per device'):
            self.save(action(name='Other'))
        with self.assertRaisesRegex(self.pc.Error, 'name exists'):
            self.save(action(devices=['APP02']))
        with mock.patch.object(self.pc, 'lifecycle_busy', return_value='an Update Center install is running'):
            rid = self.pc.api('reboot', dict(host='APP01', confirm=True), 'admin', time.time())['runs'][0]
            self.step(2)
        self.pc.api('cancel', dict(run=rid), 'admin', time.time())
        run, ar = self.run_row(rid)
        self.assertEqual((run['state'], ar['result']), ('canceled', 'canceled'))

    def test_test_run_and_view(self):
        aid = self.save(action(devices=['APP01', 'APP02']))
        with self.assertRaisesRegex(self.pc.Error, 'Confirm'):
            self.pc.api('action_test', dict(id=aid, host='APP01'), 'admin', time.time())
        rid = self.pc.api('action_test', dict(id=aid, host='APP02', confirm=True), 'admin', time.time())['runs'][0]
        with self.pc.db() as c:
            self.assertEqual(c.execute('SELECT trigger,kind FROM runs WHERE id=?', (rid,)).fetchone()[:], ('test', 'reboot'))
            with mock.patch.object(PA, 'library_scripts', return_value=None):
                v = self.pc.actions_view(c, time.time())
        self.assertEqual(v['actions'][0]['devices'], ['APP01', 'APP02']); self.assertFalse(v['library'])
        self.assertIn('service', v['types'])

    def pc_events(self):
        with self.pc.db() as c: return [r['message'] for r in c.execute('SELECT message FROM events ORDER BY id')]


class Notify(unittest.TestCase):
    def test_send_without_channels(self):
        import hxnotify
        self.assertEqual(hxnotify.send('s', 'b', cfg={}), 'No notification channels configured')
        self.assertFalse(hxnotify.configured({'smtp': {'enabled': False}}))
        self.assertTrue(hxnotify.configured({'teams': {'enabled': True, 'url': 'https://example.com/x'}}))

    def test_teams_post(self):
        import hxnotify
        seen = []
        class R:
            status = 202
            def __enter__(self): return self
            def __exit__(self, *a): return False
        opener = types.SimpleNamespace(open=lambda req, timeout: seen.append(json.loads(req.data)) or R())
        out = hxnotify.send('HyperX RMM: patching action failed on APP01', 'line', cfg={'teams': {'enabled': True, 'url': 'https://example.com/hook'}}, opener=opener)
        self.assertEqual(out, 'Teams accepted'); self.assertEqual(seen[0]['attachments'][0]['content']['body'][0]['text'], 'HyperX RMM: patching action failed on APP01')


if __name__ == '__main__':
    unittest.main()
