"""Integrations (Portainer, Docker hosts) and the patching-action steps that use them. No Docker or Portainer needed:
Docker is a stub command, Portainer a fake client."""
import json, os, pathlib, stat, subprocess, tempfile, time, types, unittest
from unittest import mock
import helpers

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
import integrations as INT  # noqa: E402
import patching_actions as PA  # noqa: E402
from test_patching_actions import FakeBroker, ctx, fake_command  # noqa: E402

KINDS = {'APP01': 'linux', 'DOCKER01': 'linux', 'WIN01': 'windows'}
INVENTORY = dict(checked=1.0, environments=[dict(id=2, name='DOCKER01', type='docker', up=True)],
                 stacks=[dict(id=5, name='media', environment=2, running=True), dict(id=6, name='books', environment=2, running=False)])
DOCKER = {'DOCKER01': dict(version='26.1.5', containers=[dict(name='web', state='running', image='nginx', project='site')])}


def action(before, after=(), devices=('APP01',)):
    return dict(name='File server', devices=list(devices), before=list(before), after=list(after))


class Settings(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        for k, v in dict(DIR=self.dir, PORTAINER=self.dir / 'portainer.json', DOCKER=self.dir / 'docker.json', LEGACY_UID=os.getuid()).items():
            p = mock.patch.object(INT, k, v); p.start(); self.addCleanup(p.stop)

    def test_clean_url(self):
        self.assertEqual(INT.clean_url('https://Portainer.example.com:9443/'), 'https://portainer.example.com:9443')
        for bad in ('http://portainer.example.com', 'https://portainer.example.com/api', 'https://u:p@portainer.example.com', 'ftp://x', ''):
            with self.subTest(bad=bad), self.assertRaises(INT.Problem): INT.clean_url(bad)

    def test_files_are_private_and_token_never_returned(self):
        INT._write(INT.PORTAINER, dict(url='https://portainer.example.com:9443', token='ptr_secretsecret', pin='ab' * 32, inventory=INVENTORY))
        self.assertEqual(stat.S_IMODE(INT.PORTAINER.stat().st_mode), 0o600)
        pub = INT.portainer_public()
        self.assertTrue(pub['configured']); self.assertNotIn('token', json.dumps(pub)); self.assertIn('AB:AB', pub['pinned'])

    def test_parse_probe(self):
        out = 'HXVERSION 26.1.5\nHXCOMPOSE 2.26.1\nHXC web\trunning\tnginx:1.27\tsite\nHXC db\texited\tpostgres:16\t\nHXC bad name\trunning\tx\t\n'
        d = INT.parse_probe(out)
        self.assertEqual(d['version'], '26.1.5'); self.assertEqual(d['compose'], '2.26.1')
        self.assertEqual([c['name'] for c in d['containers']], ['web', 'db'])  # projects first, then single containers
        with self.assertRaisesRegex(INT.Problem, 'not installed'): INT.parse_probe('HXERR Docker is not installed on this device\n')

    def test_container_action(self):
        state = {'web': 'running'}; seen = []

        def broker(req, t):
            seen.append(req)
            if 'docker restart' in req['body'] or 'docker stop' in req['body']:
                state['web'] = 'exited' if 'docker stop' in req['body'] else 'running'
            if 'docker start' in req['body']: state['web'] = 'running'
            return {'state': 'success', 'output': 'HXVERSION 26.1.5\nHXC web\t%s\tnginx\tsite\n' % state['web']}
        INT.docker_add('DOCKER01', KINDS, broker, 'admin')
        out = INT.docker_container('DOCKER01', 'web', 'stop', KINDS, broker, 'ann')
        self.assertEqual(out, {'host': 'DOCKER01', 'container': 'web', 'action': 'stop', 'state': 'exited'})
        self.assertIn("docker stop -- web", seen[-1]['body']); self.assertEqual(seen[-1]['actor'], 'ann')
        self.assertEqual(INT.docker_public()['hosts']['DOCKER01']['containers'][0]['state'], 'exited')
        self.assertEqual(INT.docker_container('DOCKER01', 'web', 'start', KINDS, broker, 'ann')['state'], 'running')
        for host, name, act, why in (('DOCKER01', 'web', 'rm', 'restart, start or stop'), ('DOCKER01', 'db', 'restart', 'not a container'),
                                     ('DOCKER01', 'web; reboot', 'restart', 'Choose a container'), ('APP01', 'web', 'restart', 'not a Docker host')):
            with self.assertRaisesRegex(INT.Problem, why): INT.docker_container(host, name, act, KINDS, broker, 'ann')
        fail = lambda req, t: {'state': 'failed', 'output': 'HXERR Error response from daemon: No such container: web\n'}
        with self.assertRaisesRegex(INT.Problem, 'No such container'): INT.docker_container('DOCKER01', 'web', 'restart', KINDS, fail, 'ann')
        import hxrbac
        self.assertEqual(hxrbac.classify('command', '/updates/command/integrations/api/docker/container', {'host': 'DOCKER01'}), ('commands', ['DOCKER01']))
        self.assertEqual(hxrbac.classify('command', '/updates/command/integrations/api/docker/add', {'host': 'DOCKER01'}), ('settings', []))

    def test_docker_add_needs_linux_agent_and_check(self):
        broker = lambda req, t: {'state': 'success', 'output': 'HXVERSION 26.1.5\nHXC web\trunning\tnginx\tsite\n'}
        with self.assertRaisesRegex(INT.Problem, 'not an enrolled Linux'): INT.docker_add('WIN01', KINDS, broker, 'admin')
        INT.docker_add('DOCKER01', KINDS, broker, 'admin')
        self.assertEqual(INT.docker_public()['hosts']['DOCKER01']['containers'][0]['project'], 'site')
        INT.docker_remove('DOCKER01'); self.assertEqual(INT.docker_public()['hosts'], {})

    def test_read_legacy(self):
        p = self.dir / 'patch-dependencies.json'
        d = dict(host='fs01.example.com', portainer_url='https://portainer.example.com:9443', smb='fs01.example.com', docker_host='docker01.example.com',
                 share_server='fs01.example.com', token='ptr_secretsecret', stacks={'media': dict(mount='/mnt/media', share='media', probe='x')})
        p.write_text(json.dumps(d)); os.chmod(p, 0o644)
        with self.assertRaisesRegex(INT.Problem, '0600'): INT.read_legacy(p)
        os.chmod(p, 0o600)
        r = INT.read_legacy(p); self.assertEqual(r['host'], 'FS01'); self.assertEqual(list(r['stacks']), ['media'])

    def test_web_guard_and_state(self):
        C = types.SimpleNamespace(PREFIX='/updates/command/', HOST='ops.example.com', APP=pathlib.Path('.'), registered=lambda: KINDS)
        h = types.SimpleNamespace(headers={}, out=None); h.reply = lambda code, body, *a: setattr(h, 'out', (code, body))
        actor = {'user': 'admin'}
        with self.assertRaisesRegex(ValueError, 'guard'): INT.web(h, False, '/updates/command/integrations/api/state', actor, C, None, None, None)
        h.headers = {'X-HX-Integrations': '1'}
        INT.web(h, False, '/updates/command/integrations/api/state', actor, C, None, None, None)
        self.assertEqual(h.out[0], 200); self.assertEqual([a['name'] for a in h.out[1]['agents']], ['APP01', 'DOCKER01'])
        h.headers = {'X-HX-Integrations': '1', 'Origin': 'https://evil.example.com'}
        with self.assertRaisesRegex(ValueError, 'origin'): INT.web(h, True, '/updates/command/integrations/api/docker/check', actor, C, None, None, None)

    def test_remove_refused_while_in_use(self):
        INT._write(INT.PORTAINER, dict(url='https://portainer.example.com:9443', token='ptr_secretsecret', inventory={}))
        C = types.SimpleNamespace(PREFIX='/updates/command/', HOST='ops.example.com', APP=pathlib.Path('.'), registered=lambda: KINDS)
        h = types.SimpleNamespace(headers={'X-HX-Integrations': '1', 'Origin': 'https://ops.example.com', 'Content-Type': 'application/json'}, out=None)
        h.reply = lambda code, body, *a: setattr(h, 'out', (code, body)); h.data = lambda *a: {}
        INT.web(h, True, '/updates/command/integrations/api/portainer/remove', {'user': 'admin'}, C, None, lambda k, n: ['File server'], lambda *a: None)
        self.assertEqual(h.out[0], 400); self.assertIn('File server', h.out[1]['error']); self.assertTrue(INT.PORTAINER.exists())


class StepValidation(unittest.TestCase):
    def test_portainer_steps(self):
        a = PA.clean_action(action([dict(type='portainer_stop', environment=2, stacks=['media'])], [dict(type='portainer_start', environment=2, stacks=['media'])]), KINDS, {}, INVENTORY, DOCKER)
        self.assertEqual(a['before'][0], dict(type='portainer_stop', device='', timeout=5, environment=2, env_name='DOCKER01', stacks=['media']))
        self.assertTrue(a['after'][0]['only_if_was_running'])
        cases = [(None, [dict(type='portainer_stop', environment=2, stacks=['media'])], 'connect Portainer'),
                 (INVENTORY, [dict(type='portainer_stop', environment=9, stacks=['media'])], 'environment'),
                 (INVENTORY, [dict(type='portainer_stop', environment=2, stacks=[])], 'at least one stack'),
                 (INVENTORY, [dict(type='portainer_stop', environment=2, stacks=['ghost'])], 'not found')]
        for inv, before, text in cases:
            with self.subTest(text=text), self.assertRaisesRegex(PA.Invalid, text): PA.clean_action(action(before), KINDS, {}, inv, DOCKER)

    def test_docker_steps(self):
        a = PA.clean_action(action([dict(type='docker_stop', device='DOCKER01', containers=['web'], projects=['site'])]), KINDS, {}, None, DOCKER)
        self.assertEqual((a['before'][0]['containers'], a['before'][0]['projects']), (['web'], ['site']))
        cases = [([dict(type='docker_stop', containers=['web'])], 'not a Docker host'),  # "this device" is APP01
                 ([dict(type='docker_stop', device='DOCKER01')], 'at least one container'),
                 ([dict(type='docker_stop', device='DOCKER01', containers=['bad name'])], 'invalid container')]
        for before, text in cases:
            with self.subTest(text=text), self.assertRaisesRegex(PA.Invalid, text): PA.clean_action(action(before), KINDS, {}, None, DOCKER)


STUB = r"""#!/bin/bash
# docker stub: one file per container in $HXD holding its state; $HXD/project-NAME lists a project's containers.
case "$1" in
 inspect)
  if [ "$2" = --type ]; then [ -f "$HXD/$4" ]; exit; fi
  c="$4"; [ -f "$HXD/$c" ] || exit 1; s=$(cat "$HXD/$c")
  case "$3" in *Running*) [ "$s" = running ] && echo true || echo false;; *) echo "$s/";; esac;;
 ps) p=${4#label=com.docker.compose.project=}; cat "$HXD/project-$p" 2>/dev/null;;
 stop) shift 3; for c; do echo exited >"$HXD/$c"; echo "$c" >>"$HXD/log"; done;;
 start) shift; for c; do echo running >"$HXD/$c"; echo "start $c" >>"$HXD/log"; done;;
esac
"""


class DockerScripts(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp()); bin_ = self.d / 'bin'; bin_.mkdir(); self.state = self.d / 'state'; self.state.mkdir()
        (bin_ / 'docker').write_text(STUB); os.chmod(bin_ / 'docker', 0o755)
        self.env = dict(os.environ, PATH=f'{bin_}:/usr/bin:/bin', HXD=str(self.state))
        for n, s in (('web', 'running'), ('db', 'running'), ('cache', 'exited')): (self.state / n).write_text(s + '\n')
        (self.state / 'project-site').write_text('web\ndb\n')

    def run_script(self, body):
        r = subprocess.run(['bash', '-c', body], env=self.env, capture_output=True, text=True, timeout=20)
        return r.returncode, r.stdout

    def test_stop_records_state_and_start_skips(self):
        code, out = self.run_script(PA.docker_script('stop', ['cache'], ['site'], 60))
        self.assertEqual(code, 0, out)
        self.assertIn('HXSTATE container=web running=1', out); self.assertIn('HXSTATE container=cache running=0', out)
        self.assertEqual((self.state / 'web').read_text().strip(), 'exited')
        code, out = self.run_script(PA.docker_script('start', ['cache'], ['site'], 60, skip=['cache']))
        self.assertEqual(code, 0, out); self.assertIn('cache was not running before', out)
        self.assertEqual((self.state / 'cache').read_text().strip(), 'exited'); self.assertEqual((self.state / 'db').read_text().strip(), 'running')

    def test_missing_container_fails(self):
        code, out = self.run_script(PA.docker_script('stop', ['ghost'], [], 60))
        self.assertEqual(code, 3); self.assertIn('ghost not found', out)

    def test_run_step_carries_state(self):
        steps = PA.plan(PA.clean_action(action([dict(type='docker_stop', device='DOCKER01', containers=['cache', 'web'])],
                                               [dict(type='docker_start', device='DOCKER01', containers=['cache', 'web'])]), KINDS, {}, None, DOCKER), 'APP01')
        def broker(req, t):
            code, out = self.run_script(req['body']); return {'state': 'success' if code == 0 else 'failed', 'code': code, 'output': out}
        v = {}; c = ctx(broker); c.kinds = KINDS
        self.assertEqual(PA.run_phase(steps, 'before', c, v, 'Docker', lambda s, x: None)[0], True)
        self.assertEqual(v, {'docker:DOCKER01:cache': False, 'docker:DOCKER01:web': True})
        PA.run_phase(steps, 'after', c, v, 'Docker', lambda s, x: None)
        self.assertEqual(steps[1]['state'], 'passed'); self.assertEqual((self.state / 'cache').read_text().strip(), 'exited')


class FakePortainer:
    """Stacks with Status 1 (active) or 2 (inactive); containers follow the stack after one poll."""
    def __init__(self, status):
        self.status = dict(status); self.calls = []; self.lag = {}

    def env_id(self, name): return 2

    def stacks(self, env): return {n: {'Id': i, 'Name': n, 'Status': s} for i, (n, s) in enumerate(self.status.items(), 5)}

    def containers(self, env, project):
        if self.lag.pop(project, False): run = self.status[project] != 1
        else: run = self.status[project] == 1
        return ({'app': 1}, {'app': 1}) if run else ({}, {})

    def stack_action(self, sid, env, op):
        n = next(k for k, i in zip(self.status, range(5, 99)) if i == sid); self.calls.append((op, n))
        self.status[n] = 2 if op == 'stop' else 1; self.lag[n] = True


class PortainerSteps(unittest.TestCase):
    def test_stop_then_start_only_what_ran(self):
        p = FakePortainer({'media': 1, 'books': 2})
        steps = PA.plan(PA.clean_action(action([dict(type='portainer_stop', environment=2, stacks=['media', 'books'])],
                                               [dict(type='portainer_start', environment=2, stacks=['media', 'books'])]), KINDS, {}, INVENTORY, None), 'APP01')
        c = ctx(FakeBroker()); c.portainer = lambda: p; v = {}
        self.assertTrue(PA.run_phase(steps, 'before', c, v, 'File server', lambda s, x: None)[0])
        self.assertEqual(p.calls, [('stop', 'media')]); self.assertEqual(v['portainer:2:media'], dict(running=True, services={'app': 1}))
        PA.run_phase(steps, 'after', c, v, 'File server', lambda s, x: None)
        self.assertEqual(p.calls[-1], ('start', 'media')); self.assertEqual(p.status['books'], 2)
        self.assertEqual(steps[1]['state'], 'passed'); self.assertIn('books: was not running before', steps[1]['output'])

    def test_not_connected_and_missing_stack(self):
        steps = PA.plan(PA.clean_action(action([dict(type='portainer_stop', environment=2, stacks=['media'])]), KINDS, {}, INVENTORY, None), 'APP01')
        c = ctx(FakeBroker()); c.portainer = None
        self.assertEqual(PA.run_step(steps[0], c, {}, 'x')[0], 'failed')
        c.portainer = lambda: FakePortainer({'books': 1})
        state, message, _ = PA.run_step(steps[0], c, {}, 'x'); self.assertEqual(state, 'failed'); self.assertIn('media not found', message)


class Migration(unittest.TestCase):
    def test_legacy_file_becomes_an_action_once(self):
        import importlib, sys
        sys.modules.pop('patch_center', None); pc = importlib.import_module('patch_center')
        root = pathlib.Path(tempfile.mkdtemp()); pc.C = fake_command(root); pc.C.registered = lambda: {'FS01': 'windows', 'DOCKER01': 'linux'}
        pc.setup(root / 'patches.sqlite3')
        idir = root / 'integrations'
        for k, v in dict(DIR=idir, PORTAINER=idir / 'portainer.json', DOCKER=idir / 'docker.json', LEGACY_UID=os.getuid()).items():
            p = mock.patch.object(INT, k, v); p.start(); self.addCleanup(p.stop)
        refresh = mock.patch.object(INT, 'portainer_refresh', side_effect=OSError('offline')); refresh.start(); self.addCleanup(refresh.stop)
        legacy = root / 'patch-dependencies.json'
        legacy.write_text(json.dumps(dict(host='fs01.example.com', portainer_url='https://portainer.example.com:9443', smb='fs01.example.com',
                                          docker_host='docker01.example.com', share_server='fs01.example.com', token='ptr_secretsecret',
                                          stacks={'media': dict(mount='/mnt/media/', share='media', probe='x')})))
        os.chmod(legacy, 0o600)
        with pc.db() as c:
            aid = pc.migrate_legacy(c, time.time(), legacy)
            a = c.execute('SELECT * FROM actions WHERE id=?', (aid,)).fetchone()
            self.assertEqual(a['name'], 'File server')
            self.assertEqual([s['type'] for s in json.loads(a['after'])], ['wait_device', 'tcp_port', 'mount', 'portainer_start'])
            self.assertEqual(json.loads(a['after'])[2], dict(type='mount', device='DOCKER01', timeout=5, path='/mnt/media', server='fs01.example.com'))
            self.assertEqual(c.execute('SELECT action FROM action_hosts WHERE host=?', ('FS01',)).fetchone()[0], aid)
            self.assertTrue((legacy.parent / 'patch-dependencies.json.migrated').exists())
            self.assertEqual(json.loads(INT.PORTAINER.read_text())['token'], 'ptr_secretsecret')
            legacy.write_text((legacy.parent / 'patch-dependencies.json.migrated').read_text()); os.chmod(legacy, 0o600)
            self.assertIsNone(pc.migrate_legacy(c, time.time(), legacy))  # marked done: never twice

    def test_kick_wakes_the_scheduler(self):
        import patch_center as pc
        pc.KICK.clear(); pc.kick(); self.assertTrue(pc.KICK.is_set())


if __name__ == '__main__':
    unittest.main()
