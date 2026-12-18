"""Software page (HX SOFTWARE 1.0): package library, deployments through signed sw_* tickets, app policies, inventory
changes, roles and the agents' side of the tickets."""
import contextlib, json, pathlib, re, sqlite3, tempfile, threading, time, types, unittest
from unittest import mock
import helpers
from helpers import ROOT

import hxsoftware as SW
import hxrbac

DEP = 'a' * 32
FIREFOX = {'name': 'Mozilla Firefox', 'category': 'Browsers', 'windows': {'source': 'winget', 'package': 'Mozilla.Firefox', 'detect': 'Mozilla Firefox*'},
           'linux': {'source': 'apt', 'package': 'firefox-esr'}}
HTOP = {'name': 'htop', 'linux': {'source': 'apt', 'package': 'htop'}}


def inventory_db(path, hosts):
    """hxvuln's inventory.db layout with {HOST: (kind, received, [(name, version)])}."""
    con = sqlite3.connect(path)
    con.executescript('''CREATE TABLE hosts(host TEXT PRIMARY KEY, kind TEXT, received REAL, sampled REAL, manager TEXT, os TEXT, os_label TEXT,
                         kernel TEXT, hardware TEXT, hotfixes TEXT, truncated INTEGER, packages INTEGER);
                         CREATE TABLE packages(host TEXT, name TEXT, version TEXT, arch TEXT, source TEXT, source_version TEXT, vendor TEXT);''')
    for h, (kind, rec, apps) in hosts.items():
        con.execute('INSERT INTO hosts(host,kind,received,packages) VALUES(?,?,?,?)', (h, kind, rec, len(apps)))
        con.executemany('INSERT INTO packages(host,name,version) VALUES(?,?,?)', [(h, n, v) for n, v in apps])
    con.commit(); con.close()


class Rules(unittest.TestCase):
    def test_package_validation(self):
        p = SW.clean_package(FIREFOX)
        self.assertEqual(p['windows'], {'source': 'winget', 'package': 'Mozilla.Firefox', 'version': '', 'detect': 'Mozilla Firefox*'})
        self.assertEqual(p['linux']['package'], 'firefox-esr')
        for bad, why in ((dict(FIREFOX, windows={'source': 'apt', 'package': 'x'}), 'Choose'),
                         (dict(FIREFOX, linux={'source': 'apt', 'package': 'Bad Name'}), 'not valid'),
                         (dict(FIREFOX, linux={'source': 'apt', 'package': 'htop; rm -rf /'}), 'not valid'),
                         (dict(FIREFOX, windows={'source': 'winget', 'package': 'A.B', 'version': '1 2'}), 'pinned'),
                         ({'name': 'Nothing'}, 'Windows or a Linux'),
                         (dict(FIREFOX, name=''), 'Name')):
            with self.assertRaises(SW.Invalid) as e:
                SW.clean_package(bad)
            self.assertIn(why, str(e.exception))
        with self.assertRaises(SW.Invalid):
            SW.clean_package(FIREFOX, [dict(id='p00000001', name='mozilla firefox')])

    def test_wires(self):
        p = SW.clean_package(dict(FIREFOX, linux={'source': 'apt', 'package': 'firefox-esr', 'version': '1:128.5-1'}))
        self.assertEqual(SW.wire('install', DEP, p['windows']), f'sw_install:{DEP}:winget:Mozilla.Firefox')
        self.assertEqual(SW.wire('install', DEP, p['linux']), f'sw_install:{DEP}:apt:firefox-esr=1:128.5-1')
        self.assertEqual(SW.wire('remove', DEP, p['linux']), f'sw_remove:{DEP}:apt:firefox-esr')   # removal never pins a version
        self.assertTrue(SW.wire_ok('sw_status:' + DEP))
        for w in (f'sw_remove:{DEP}:apt:openssh-server', f'sw_remove:{DEP}:apt:systemd', f'sw_remove:{DEP}:winget:Microsoft.WindowsTerminal',
                  f'sw_remove:{DEP}:apt:hyperx-agent', f'sw_remove:{DEP}:apt:htop=1', f'sw_install:{DEP}:apt:Bad', f'sw_install:{DEP}:apt:a b',
                  f'sw_install:{DEP}:msi:thing', f'sw_install:{DEP[:31]}:apt:htop', 'sw_status:xyz', f'sw_install:{DEP}:apt:htop\n'):
            self.assertFalse(SW.wire_ok(w), w)
        self.assertTrue(SW.wire_ok(f'sw_install:{DEP}:apt:openssh-server'))   # installing a protected package is fine
        self.assertEqual(SW.wire_kind(f'sw_install:{DEP}:choco:googlechrome'), 'windows')
        with self.assertRaises(SW.Invalid):
            SW.wire('remove', DEP, {'source': 'apt', 'package': 'sudo', 'version': ''})

    def test_policy_and_violations(self):
        pk = {'p00000001': dict(SW.clean_package(FIREFOX), id='p00000001'), 'p00000002': dict(SW.clean_package(HTOP), id='p00000002')}
        pol = dict(SW.clean_policy({'name': 'Office', 'blocked': [{'pattern': 'uTorrent*', 'platform': 'windows'}, {'pattern': '*firefox*', 'package': 'p00000001'}],
                                    'required': ['p00000002'], 'scope': 'all'}, pk), id='y00000001')
        self.assertEqual(pol['enforce'], 'report')
        inv = {'PC01': {'kind': 'windows', 'apps': [('uTorrent 3.6', '3.6'), ('Mozilla Firefox (x64 en-US)', '128.0'), ('7-Zip 24.08', '24.08')]},
               'APP01': {'kind': 'linux', 'apps': [('firefox-esr', '128.5'), ('bash', '5.2')]},
               'APP02': {'kind': 'linux', 'apps': [('htop', '3.3')]}}
        rows = SW.violations([pol], pk, inv, {'y00000001': {'PC01', 'APP01', 'APP02'}})
        got = sorted((r['host'], r['type'], r['app'], r['fix']) for r in rows)
        self.assertEqual(got, [('APP01', 'blocked', 'firefox-esr', 'remove'), ('APP01', 'missing', 'htop', 'install'),
                               ('PC01', 'blocked', 'Mozilla Firefox (x64 en-US)', 'remove'), ('PC01', 'blocked', 'uTorrent 3.6', '')])
        self.assertEqual(SW.violations([dict(pol, enabled=False)], pk, inv, {'y00000001': {'PC01'}}), [])
        for bad in ({'name': 'x'}, {'name': 'x', 'blocked': [{'pattern': '**'}]}, {'name': 'x', 'required': ['p99999999']},
                    {'name': 'x', 'required': ['p00000002'], 'enforce': 'always'}, {'name': 'x', 'required': ['p00000002'], 'scope': {'groups': []}}):
            with self.assertRaises(SW.Invalid):
                SW.clean_policy(bad, pk, group_ids={1}, client_ids={1})
        self.assertEqual(SW.clean_policy({'name': 'x', 'required': ['p00000002'], 'scope': {'clients': [2, 2]}}, pk, client_ids={2})['scope'], {'clients': [2]})

    def test_scope_hosts(self):
        hosts = ['PC01', 'PC02', 'APP01']
        self.assertEqual(SW.scope_hosts({'all': True}, hosts), {'PC01', 'PC02', 'APP01'})
        self.assertEqual(SW.scope_hosts({'groups': [1, 9]}, hosts, lambda g: {1: ['pc01', 'GONE']}[g]), {'PC01'})
        self.assertEqual(SW.scope_hosts({'clients': [3]}, hosts, client_hosts=lambda c: {'APP01'}), {'APP01'})

    def test_diff_and_applications(self):
        old = [('7-Zip', '23.01'), ('VLC', '3.0'), ('Git', '2.40')]
        new = [('7-Zip', '24.08'), ('Git', '2.40'), ('Firefox', '128')]
        self.assertEqual(SW.diff(old, new), [('updated', '7-Zip', '23.01', '24.08'), ('installed', 'Firefox', '', '128'), ('removed', 'VLC', '3.0', '')])
        inv = {'PC01': {'kind': 'windows', 'apps': [('7-Zip', '24.08'), ('Git', '2.40')]}, 'PC02': {'kind': 'windows', 'apps': [('7-Zip', '23.01')]},
               'APP01': {'kind': 'linux', 'apps': [('git', '2.39')]}}
        total, rows = SW.applications(inv)
        self.assertEqual(total, 3); self.assertEqual((rows[0]['name'], rows[0]['count']), ('7-Zip', 2))
        self.assertEqual(SW.applications(inv, visible={'PC02'})[1][0]['devices'], ['PC02'])
        self.assertEqual([r['kind'] for r in SW.applications(inv, query='GIT')[1]], ['windows', 'linux'])
        self.assertEqual(SW.applications(inv, platform='linux')[0], 1)

    def test_glob_is_literal_about_brackets(self):
        self.assertTrue(SW.matches('Thing [beta]', 'thing [beta]')); self.assertFalse(SW.matches('Thing b', 'thing [abc]'))


class Roles(unittest.TestCase):
    def test_classify(self):
        c = lambda op, body: hxrbac.classify('command', '/updates/command/software/api/' + op, body)
        self.assertEqual(c('deploy', {'hosts': ['PC01', 'PC02']}), ('software.deploy', ['PC01', 'PC02']))
        self.assertEqual(c('fix', {'policy': 'y1', 'hosts': ['PC01']}), ('software.deploy', ['PC01']))
        self.assertEqual(c('cancel', {'id': DEP}), ('software.deploy', hxrbac.STOP))
        self.assertEqual(c('package', {}), ('software.edit', []))
        self.assertEqual(c('policy', {'policy': {'enforce': 'report'}}), ('software.edit', []))
        self.assertEqual(c('policy', {'policy': {'enforce': 'auto'}}), ('admin', []))
        self.assertEqual(c('mystery', {}), ('settings', []))
        self.assertIn('software.deploy', hxrbac.APPROVABLE)
        self.assertEqual(hxrbac.PERMISSIONS['software.deploy'][1], 'device'); self.assertEqual(hxrbac.PERMISSIONS['software.edit'][1], 'server')


class FakeCommand:
    PREFIX = '/updates/command/'; HOST = 'rmm.example.com'

    def __init__(self, root):
        self.ROOT = self.APP = root; self.LOCK = threading.RLock(); self.WAKE = threading.Condition(self.LOCK)
        self.agents = {'PC01': ('windows', True, '1.3.0'), 'APP01': ('linux', True, '1.3.0'), 'OLD01': ('linux', True, '1.2.0'),
                       'OFF01': ('linux', False, '1.3.0')}
        self.SOFTWARE_CAPS = {('PC01', 'windows'): True, ('APP01', 'linux'): True, ('OFF01', 'linux'): True, ('DC01', 'linux'): True}
        self.on = True

    def fleet(self):
        return [dict(name=n, kind=k, version=v, online=o, ready=o, channel=o) for n, (k, o, v) in self.agents.items()]

    def available(self):
        return self.on

    def clean(self, c, now):
        pass

    @contextlib.contextmanager
    def db(self):
        c = sqlite3.connect(self.ROOT / 'jobs.sqlite3', isolation_level=None); c.row_factory = sqlite3.Row
        c.execute('CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,host TEXT,kind TEXT,action TEXT,created REAL,expires REAL,actor TEXT,state TEXT,issued REAL,finished REAL,result TEXT)')
        try: yield c
        finally: c.close()

    def jobs(self, host=None):
        with self.db() as c:
            return [dict(r) for r in c.execute('SELECT * FROM jobs' + (' WHERE host=?' if host else '') + ' ORDER BY created,rowid', (host,) if host else ())]

    def answer(self, host, state, data):
        """The agent finishes the newest open job of host."""
        with self.db() as c:
            j = c.execute("SELECT id FROM jobs WHERE host=? AND state='queued' ORDER BY rowid DESC LIMIT 1", (host,)).fetchone()
            c.execute('UPDATE jobs SET state=?,result=? WHERE id=?', (state, json.dumps(data), j['id']))
            return j['id']


class Flow(unittest.TestCase):
    def setUp(self):
        import importlib, sys
        sys.modules.pop('software', None)
        self.sw = importlib.import_module('software')
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.C = FakeCommand(self.root)
        self.sw.start(self.C, thread=False)
        self.sw.INVENTORY = self.root / 'inventory.db'
        self.audit = mock.patch('hxaudit.record').start()
        self.prot = mock.patch('hxsettings.protected', side_effect=lambda h: h.upper() == 'DC01').start()
        self.sw.STATE.update(violations=[], evaluated=0, inventory=0, error=None)

    def tearDown(self):
        mock.patch.stopall()

    def req(self, op, d, who='admin @ 192.0.2.10'):
        return self.sw.request(op, d, {'user': 'admin', 'role': 'admin'}, who)

    def pkg(self, p=FIREFOX):
        return self.req('package', {'package': p})['id']

    def targets(self, dep):
        with self.sw.db() as c:
            return {r['host']: dict(r) for r in c.execute('SELECT * FROM targets WHERE deployment=?', (dep,))}

    def test_install_end_to_end(self):
        pid = self.pkg()
        dep = self.req('deploy', {'op': 'install', 'package': pid, 'hosts': ['PC01', 'APP01', 'OLD01', 'OFF01'], 'confirm': True})['id']
        t = self.targets(dep)
        self.assertEqual(t['PC01']['wire'], f'sw_install:{dep}:winget:Mozilla.Firefox'); self.assertEqual(t['APP01']['wire'], f'sw_install:{dep}:apt:firefox-esr')
        self.sw.dispatch()
        t = self.targets(dep)
        self.assertEqual((t['PC01']['state'], t['APP01']['state'], t['OLD01']['state'], t['OFF01']['state']), ('sent', 'sent', 'waiting', 'waiting'))
        self.assertIn('Waiting for the agent to update', t['OLD01']['message']); self.assertIn('online', t['OFF01']['message'])
        self.assertTrue(all(self.sw.allowed(j['host'], j['kind'], j['action']) for j in self.C.jobs()))
        # The agents start the work in the background; a status ticket follows.
        self.C.answer('PC01', 'completed', {'started': True, 'deployment': dep})
        self.C.answer('APP01', 'completed', {'started': False, 'state': 'refused', 'message': 'Another installation is running on this device'})
        self.sw.dispatch()
        t = self.targets(dep)
        self.assertEqual(t['PC01']['state'], 'running'); self.assertEqual((t['APP01']['state'], t['APP01']['message'][:7]), ('refused', 'Another'))
        with self.sw.db() as c: c.execute('UPDATE targets SET polled=0')
        self.sw.dispatch()
        self.assertEqual(self.C.jobs('PC01')[-1]['action'], 'sw_status:' + dep)
        self.C.answer('PC01', 'completed', {'state': 'running', 'message': 'Installing Mozilla.Firefox'})
        self.sw.dispatch(); self.assertEqual(self.targets(dep)['PC01']['message'], 'Installing Mozilla.Firefox')
        with self.sw.db() as c: c.execute('UPDATE targets SET polled=0')
        self.sw.dispatch()
        self.C.answer('PC01', 'completed', {'state': 'succeeded', 'message': 'Installed 128.0', 'version': '128.0', 'reboot_required': False})
        self.sw.dispatch()
        t = self.targets(dep)['PC01']
        self.assertEqual((t['state'], t['message'], json.loads(t['result'])['version']), ('succeeded', 'Installed 128.0', '128.0'))
        self.assertEqual(self.C.jobs('PC01')[-1]['action'], 'patch_scan')   # fresh inventory soon after
        # The old agent updates and gets its ticket.
        self.C.SOFTWARE_CAPS[('OLD01', 'linux')] = True; self.sw.dispatch()
        self.assertEqual(self.targets(dep)['OLD01']['state'], 'sent')

    def test_refusals_and_cancel(self):
        pid = self.pkg(HTOP)
        self.C.agents['DC01'] = ('linux', True, '1.3.0')
        dep = self.req('deploy', {'op': 'install', 'package': pid, 'hosts': ['PC01', 'DC01', 'OFF01'], 'confirm': True})['id']
        t = self.targets(dep)
        self.assertEqual((t['PC01']['state'], t['DC01']['state'], t['OFF01']['state']), ('skipped', 'refused', 'waiting'))
        self.assertFalse(self.sw.allowed('DC01', 'linux', f'sw_install:{dep}:apt:htop'))
        self.assertFalse(self.sw.allowed('PC01', 'windows', f'sw_install:{dep}:apt:htop'))
        self.req('cancel', {'id': dep}); self.sw.dispatch()
        self.assertEqual(self.targets(dep)['OFF01']['state'], 'canceled')
        with self.assertRaises(self.sw.Error):
            self.req('deploy', {'op': 'install', 'package': pid, 'hosts': ['PC01'], 'confirm': True})   # nothing can take it
        with self.assertRaises(self.sw.Error):
            self.req('deploy', {'op': 'install', 'package': pid, 'hosts': ['NOPE01'], 'confirm': True})
        with self.assertRaises(self.sw.Error):
            self.req('deploy', {'op': 'install', 'package': pid, 'hosts': ['APP01']})   # not confirmed

    def test_lost_ticket_is_retried_then_fails(self):
        pid = self.pkg(HTOP)
        dep = self.req('deploy', {'op': 'remove', 'package': pid, 'hosts': ['APP01'], 'confirm': True})['id']
        self.assertEqual(self.targets(dep)['APP01']['wire'], f'sw_remove:{dep}:apt:htop')
        for i in range(self.sw.MAX_ATTEMPTS):
            self.sw.dispatch(); self.C.answer('APP01', 'expired', {}); self.sw.dispatch()
        self.assertEqual(self.targets(dep)['APP01']['state'], 'failed')

    def test_policy_evaluation_changes_and_auto_fix(self):
        fx, ht = self.pkg(), self.pkg(HTOP)
        inventory_db(self.sw.INVENTORY, {'PC01': ('windows', 100.0, [('Mozilla Firefox (x64)', '127.0')]), 'APP01': ('linux', 100.0, [('bash', '5.2')])})
        with mock.patch('hxgroups.devices', return_value=[]):
            self.sw.evaluate(now=1000.0)
            yid = self.req('policy', {'policy': {'name': 'Servers', 'blocked': [{'pattern': 'Mozilla Firefox*', 'platform': 'windows', 'package': fx}],
                                                 'required': [ht]}})['id']
            rows = self.sw.evaluate(now=1001.0)
            self.assertEqual(sorted((r['host'], r['fix']) for r in rows), [('APP01', 'install'), ('PC01', 'remove')])
            self.assertEqual(self.C.jobs(), [])   # report only: nothing is sent
            self.assertEqual(self.req('fix', {'policy': yid, 'hosts': ['PC01'], 'confirm': True})['ids'].__len__(), 1)
            self.sw.dispatch(); self.assertEqual(self.C.jobs('PC01')[0]['action'].split(':')[0], 'sw_remove')
            # Automatic enforcement: the missing package is installed once, and recorded in the audit log.
            with self.sw.db() as c:
                c.execute('UPDATE policies SET data=? WHERE id=?', (SW.dumps(dict(json.loads(c.execute('SELECT data FROM policies').fetchone()[0]), enforce='auto')), yid))
            self.sw.evaluate(now=1002.0); self.sw.evaluate(now=1003.0)
            with self.sw.db() as c:
                deps = [dict(r) for r in c.execute("SELECT * FROM deployments WHERE trigger LIKE 'policy:%' ORDER BY created")]
            self.assertEqual(sorted((d['op'], d['name']) for d in deps), [('install', 'htop'), ('remove', 'Mozilla Firefox')])
            self.assertEqual(self.audit.call_args[0][1], 'software.policy_install')
            # A new inventory shows the change.
            inventory_db(self.sw.INVENTORY.with_name('new.db'), {'PC01': ('windows', 200.0, [('Mozilla Firefox (x64)', '128.0')]), 'APP01': ('linux', 100.0, [('bash', '5.2')])})
            self.sw.INVENTORY.with_name('new.db').replace(self.sw.INVENTORY)
            self.sw.evaluate(now=1004.0)
        with self.sw.db() as c:
            ch = [tuple(r) for r in c.execute('SELECT host,change,name,old,new FROM changes')]
        self.assertEqual(ch, [('PC01', 'updated', 'Mozilla Firefox (x64)', '127.0', '128.0')])
        with self.assertRaises(self.sw.Error):
            self.req('package_delete', {'id': ht})   # used by a policy

    def test_view_for_a_client_limited_person(self):
        self.pkg()
        inventory_db(self.sw.INVENTORY, {'PC01': ('windows', 1.0, [('7-Zip', '24')]), 'APP01': ('linux', 1.0, [('htop', '3')])})
        with mock.patch('hxgroups.devices', return_value=[]), mock.patch('hxgroups.snapshot', return_value={'groups': []}), \
             mock.patch('hxclients.snapshot', return_value={'clients': [{'id': 1, 'name': 'Default'}, {'id': 2, 'name': 'Example Ltd'}],
                                                            'devices': {'PC01': {'client': 2}, 'APP01': {'client': 1}}}), \
             mock.patch('hxclients.hosts_of', return_value=set()):
            v = self.sw.view({'user': 'pat', 'role': 'viewer'}, visible={'PC01'})
        self.assertEqual([d['name'] for d in v['devices']], ['PC01']); self.assertEqual([a['name'] for a in v['applications']], ['7-Zip'])
        self.assertEqual(v['clients'], [{'id': 2, 'name': 'Example Ltd'}]); self.assertEqual(v['can'], {'edit': False, 'deploy': False, 'auto': False})


def linux_agent(base):
    g = {'__name__': 'agent_test', '__file__': str(base / 'agent.py')}
    exec(compile((ROOT / 'src/agent-release/linux-agent.py').read_text(), 'linux-agent.py', 'exec'), g)
    g['BASE'] = base
    return g


class LinuxAgent(unittest.TestCase):
    def setUp(self):
        self.base = pathlib.Path(tempfile.mkdtemp()); self.g = linux_agent(self.base)

    def test_tickets(self):
        v = self.g['valid_action']
        self.assertTrue(v(f'sw_install:{DEP}:apt:htop')); self.assertTrue(v(f'sw_install:{DEP}:apt:htop=3.3.0-4')); self.assertTrue(v('sw_status:' + DEP))
        for bad in (f'sw_install:{DEP}:winget:Mozilla.Firefox', f'sw_remove:{DEP}:apt:openssh-server', f'sw_remove:{DEP}:apt:htop=1',
                    f'sw_install:{DEP}:apt:HTOP', f'sw_install:{DEP}:apt:htop;id'):
            self.assertFalse(v(bad), bad)

    def test_start_and_status(self):
        g = self.g; run = mock.Mock()
        with mock.patch.dict(g, patch_status=lambda: {'running': False}), mock.patch('subprocess.run', run), mock.patch('pathlib.Path.is_file', return_value=True):
            out = g['sw_start'](f'sw_install:{DEP}:apt:htop')
            self.assertEqual(out['started'], True)
            args = run.call_args[0][0]
            self.assertEqual(args[-3:], [str(self.base / 'agent.py'), 'software', f'sw_install:{DEP}:apt:htop'])
            self.assertEqual(g['sw_start'](f'sw_install:{DEP}:apt:htop')['note'], 'already started')
            (self.base / 'software.disabled').touch()
            self.assertEqual(g['sw_start'](f'sw_install:{"b" * 32}:apt:htop')['state'], 'refused')
        self.assertEqual(g['sw_status']('sw_status:' + DEP)['state'], 'running')
        self.assertEqual(g['sw_status']('sw_status:' + 'c' * 32)['state'], 'missing')
        st = json.loads((self.base / f'software-{DEP}.json').read_text()); st['started'] = 0
        (self.base / f'software-{DEP}.json').write_text(json.dumps(st))
        self.assertEqual(g['sw_status']('sw_status:' + DEP)['state'], 'failed')   # helper gone

    def apt(self, sim_out, installed_after, essential='no|optional', current=None):
        calls = []
        state = {'v': current}

        def run(args, **kw):
            calls.append(args)
            r = types.SimpleNamespace(returncode=0, stdout='', stderr='')
            if args[0].endswith('dpkg-query'):
                r.stdout = essential
            elif '-s' in args:
                r.stdout = sim_out
            elif args[1:3] == ['-y', '-q']:
                state['v'] = installed_after
            return r
        return calls, run, state

    def test_apply_install_and_remove(self):
        g = self.g
        calls, run, state = self.apt('Inst htop (3.3)\n', '3.3')
        with mock.patch('subprocess.run', run), mock.patch.dict(g, patch_installed=lambda p: state['v']):
            self.assertEqual(g['sw_apply']('install', 'htop', '')[:2], ('succeeded', 'Installed 3.3'))
        self.assertTrue(any(a[:4] == ['/usr/bin/apt-get', '-y', '-q', 'install'] and a[-1] == 'htop' for a in calls))
        calls, run, state = self.apt('Remv mysql-server [8]\nInst mariadb (1)\n', '1')
        with mock.patch('subprocess.run', run), mock.patch.dict(g, patch_installed=lambda p: state['v']):
            st, m, _ = g['sw_apply']('install', 'mariadb', '')
        self.assertEqual(st, 'refused'); self.assertIn('mysql-server', m)
        calls, run, state = self.apt('Remv htop [3.3]\nRemv htop-extras:amd64 [1]\n', None, current='3.3')
        with mock.patch('subprocess.run', run), mock.patch.dict(g, patch_installed=lambda p: state['v']):
            st, m, _ = g['sw_apply']('remove', 'htop', '')
        self.assertEqual(st, 'refused'); self.assertIn('htop-extras', m)
        calls, run, state = self.apt('Remv htop [3.3]\n', None, essential='|required', current='3.3')
        with mock.patch('subprocess.run', run), mock.patch.dict(g, patch_installed=lambda p: state['v']):
            self.assertEqual(g['sw_apply']('remove', 'htop', '')[0], 'refused')
        calls, run, state = self.apt('Remv htop [3.3]\n', None, current='3.3')
        with mock.patch('subprocess.run', run), mock.patch.dict(g, patch_installed=lambda p: state['v']):
            self.assertEqual(g['sw_apply']('remove', 'htop', '')[0], 'succeeded')
        with mock.patch.dict(g, patch_installed=lambda p: '3.3'):
            self.assertEqual(g['sw_apply']('install', 'htop', '')[0], 'not_applicable')
        with mock.patch.dict(g, patch_installed=lambda p: None):
            self.assertEqual(g['sw_apply']('remove', 'htop', '')[0], 'not_applicable')


class SameRulesEverywhere(unittest.TestCase):
    def test_agents_use_the_server_rules(self):
        linux = (ROOT / 'src/agent-release/linux-agent.py').read_text(); win = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()
        g = linux_agent(pathlib.Path(tempfile.mkdtemp()))
        self.assertEqual(g['SW_PROTECTED'], SW.PROTECTED.pattern)
        self.assertEqual(re.search(r"\$script:HxSwProtected='([^']*)'", win).group(1), SW.PROTECTED.pattern)
        self.assertEqual(g['SW_RE'] + r'\Z', SW.WIRE.pattern)
        self.assertEqual('^' + re.search(r"\$script:HxSwWire='\^([^']*)'", win).group(1), '^' + SW.WIRE.pattern[:-2].replace('choco|apt', 'choco') + '$')
        self.assertIn("'^sw_status:[0-9a-f]{32}$'", win)
        self.assertIn("software_capable=$true", win); self.assertIn("'software_capable':True", linux)
        self.assertIn("ValidateSet('heartbeat','patch','command','shell','desktop','desktopcapture','patchinstall','software','av','avscan','avrelease')", win)

    def test_command_hooks(self):
        cmd = (ROOT / 'src/command/command.py').read_text()
        self.assertIn("return software.allowed(host,kind,action)", cmd)
        self.assertIn("PREFIX+'software/*'", cmd)
        self.assertIn('software.start(sys.modules[__name__])', cmd)
        page = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('data-tab="software"', page); self.assertIn('src="/updates/command/software/"', page)


if __name__ == '__main__':
    unittest.main()
