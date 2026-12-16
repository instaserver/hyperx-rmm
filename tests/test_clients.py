"""HX CLIENTS 1.0: clients and sites, client-limited roles, per-client filtering of every answer, tokens and reports."""
import json, pathlib, shutil, subprocess, sys, tempfile, unittest
from unittest import mock
import helpers
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
import hxclients, hxgroups, hxrbac, hxapi, hxreports  # noqa: E402

FLEET = {'schema': 1, 'agents': [{'name': n, 'kind': k, 'os': ''} for n, k in
                                 (('FS01', 'windows'), ('FS02', 'windows'), ('DC01', 'windows'), ('WEB01', 'linux'))]}
LIMITED = {'user': 'tech', 'role': 'custom', 'role_id': 'c00000001'}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxgroups, 'DB', self.dir / 'groups.sqlite3'),
                        mock.patch.object(hxgroups, 'FLEET', self.dir / 'fleet.json'),
                        mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json')]
        for p in self.patches:
            p.start()
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        self.acme = hxclients.apply('client_save', {'name': 'Acme', 'notes': 'Example customer'}, 'ann')['id']
        self.beta = hxclients.apply('client_save', {'name': 'Beta'}, 'ann')['id']
        self.hq = hxclients.apply('site_save', {'client': self.acme, 'name': 'Main office'}, 'ann')['id']
        hxclients.apply('assign', {'hosts': ['FS01', 'FS02'], 'client': self.acme, 'site': self.hq}, 'ann')
        hxclients.apply('assign', {'hosts': ['DC01'], 'client': self.beta}, 'ann')

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def role(self, perms, clients=None, groups=None):
        hxrbac.ROLES_FILE.write_text(json.dumps({'roles': {'c00000001': {'name': 'Acme desk', 'description': '', 'permissions': perms,
                                                                        'groups': groups, 'clients': clients, 'approval': []}}, 'admin_approval': []}))


class Store(Base):
    def test_default_client_holds_unassigned_devices(self):
        snap = hxclients.snapshot()
        names = {c['name']: c for c in snap['clients']}
        self.assertEqual(snap['clients'][0]['id'], hxclients.DEFAULT)
        self.assertEqual(names['Default']['devices'], 1)            # WEB01 was never moved
        self.assertEqual(names['Acme']['devices'], 2)
        self.assertEqual(names['Acme']['sites'][0]['devices'], 2)
        self.assertEqual(snap['devices']['WEB01']['client'], hxclients.DEFAULT)
        self.assertEqual(hxclients.client_of('fs01'), self.acme)
        self.assertEqual(hxclients.hosts_of([self.acme]), {'FS01', 'FS02'})

    def test_validation(self):
        bad = [('client_save', {'name': 'acme'}, 'exists'),
               ('client_save', {'name': ''}, 'required'),
               ('client_delete', {'id': hxclients.DEFAULT, 'confirm': 'Default'}, 'cannot be deleted'),
               ('client_delete', {'id': self.acme, 'confirm': 'nope'}, 'Type the client name'),
               ('site_save', {'client': self.acme, 'name': 'main OFFICE'}, 'site with that name'),
               ('assign', {'hosts': ['FS01'], 'client': self.beta, 'site': self.hq}, 'another client'),
               ('assign', {'hosts': ['bad name'], 'client': self.beta}, 'Invalid device name'),
               ('assign', {'hosts': ['FS01'], 'client': 99}, 'Unknown client'),
               ('nope', {}, 'Unknown action')]
        for action, d, why in bad:
            with self.subTest(action=action, d=d), self.assertRaisesRegex(hxclients.Error, why):
                hxclients.apply(action, d, 'ann')

    def test_delete_moves_devices_to_default(self):
        r = hxclients.apply('client_delete', {'id': self.acme, 'confirm': 'Acme'}, 'ann')
        self.assertEqual(r['moved'], 2)
        self.assertEqual(hxclients.client_of('FS01'), hxclients.DEFAULT)
        self.assertNotIn(self.acme, hxclients.names())

    def test_move_a_group_and_back_to_default(self):
        gid = hxgroups.apply('group_save', {'name': 'Linux', 'kind': 'dynamic',
                                            'rules': {'match': 'all', 'conditions': [{'field': 'platform', 'op': 'is', 'value': 'linux'}]}}, 'ann')['id']
        self.assertEqual(hxclients.apply('assign_group', {'group': gid, 'client': self.beta}, 'ann'), {'moved': 1})
        self.assertEqual(hxclients.client_of('WEB01'), self.beta)
        hxclients.apply('assign', {'hosts': ['WEB01'], 'client': hxclients.DEFAULT}, 'ann')
        self.assertNotIn('WEB01', hxclients.mapping())
        self.assertTrue(any('Moved 1 device to Beta' in c['summary'] for c in hxclients.snapshot()['changes']))

    def test_site_delete_keeps_devices_with_client(self):
        hxclients.apply('site_delete', {'id': self.hq}, 'ann')
        self.assertEqual(hxclients.mapping()['FS01'], (self.acme, None))

    def test_command_line(self):
        out = subprocess.run([sys.executable, str(ROOT / 'src/common/hxclients.py')], capture_output=True, text=True,
                             env={'PYTHONPATH': str(ROOT / 'src/common'), 'HX_GROUPS_DB': str(self.dir / 'x.sqlite3')})
        self.assertEqual(out.returncode, 2)
        self.assertIn('hxclients.py list', out.stdout)


class Roles(Base):
    def test_validate_client_limit(self):
        ok = hxrbac.validate({'name': 'Acme desk', 'permissions': ['remote', 'scripts'], 'clients': [3, 2]}, {}, client_ids={2, 3})
        self.assertEqual(ok['clients'], [2, 3])
        self.assertIsNone(hxrbac.validate({'name': 'All', 'permissions': ['settings']}, {})['clients'])
        for d, why in (({'name': 'X', 'permissions': ['settings'], 'clients': [2]}, 'only hold device permissions'),
                       ({'name': 'X', 'permissions': [], 'clients': [9]}, 'Unknown client'),
                       ({'name': 'X', 'permissions': [], 'clients': []}, '1 to 100 clients')):
            with self.subTest(d=d), self.assertRaisesRegex(ValueError, why):
                hxrbac.validate(d, {}, client_ids={2, 3})

    def test_limited_role_acts_only_on_its_clients(self):
        self.role(['remote', 'commands', 'settings'], clients=[self.acme])
        r = hxrbac.role_of(LIMITED)
        self.assertEqual(r['clients'], [self.acme])
        self.assertEqual(r['permissions'], {'remote', 'commands'})          # server-wide permissions dropped
        self.assertTrue(hxrbac.can(LIMITED, 'remote', ['FS01']))
        self.assertFalse(hxrbac.can(LIMITED, 'remote', ['DC01']))
        self.assertFalse(hxrbac.can(LIMITED, 'remote', []))
        refusal = hxrbac.gate(LIMITED, 'command', '/updates/command/api/run', {'host': 'DC01'})
        self.assertEqual(refusal.status, 403)
        self.assertIn("clients' devices", refusal.message)
        self.assertIsNone(hxrbac.gate(LIMITED, 'command', '/updates/command/api/run', {'host': 'FS02'}))
        self.assertEqual(hxrbac.gate(LIMITED, 'ops', '/api/clients', {}).status, 403)
        self.assertEqual(hxrbac.classify('ops', '/api/clients'), ('admin', []))
        self.assertEqual(hxrbac.summary(LIMITED)['clients'], [self.acme])

    def test_groups_and_clients_both_apply(self):
        gid = hxgroups.apply('group_save', {'name': 'Servers', 'kind': 'static'}, 'ann')['id']
        hxgroups.apply('group_add', {'id': gid, 'hosts': ['FS01', 'DC01']}, 'ann')
        self.role(['remote'], clients=[self.acme], groups=[gid])
        self.assertTrue(hxrbac.can(LIMITED, 'remote', ['FS01']))
        self.assertFalse(hxrbac.can(LIMITED, 'remote', ['FS02']))   # Acme, but not in the group
        self.assertFalse(hxrbac.can(LIMITED, 'remote', ['DC01']))   # in the group, but Beta

    def test_damaged_limit_sees_nothing(self):
        self.role(['remote'], clients='everything')
        self.assertEqual(hxrbac.role_of(LIMITED)['clients'], [])
        self.assertFalse(hxrbac.can(LIMITED, 'remote', ['FS01']))
        self.assertEqual(hxclients.view(LIMITED).allowed, set())

    def test_unreadable_roles_fail_closed_for_custom(self):
        hxrbac.ROLES_FILE.write_text('not json')
        self.assertEqual(hxrbac.role_of(LIMITED)['clients'], [])
        self.assertIsNone(hxrbac.role_of({'user': 'a', 'role': 'viewer'})['clients'])


class Views(Base):
    def test_view_for_roles_and_switcher(self):
        self.assertTrue(hxclients.view({'user': 'a', 'role': 'admin'}, {}).all)
        v = hxclients.view({'user': 'a', 'role': 'admin'}, {'Cookie': '%s=%d' % (hxclients.COOKIE, self.beta)})
        self.assertEqual((v.allowed, v.limited, v.selected), ({'DC01'}, False, self.beta))
        self.assertTrue(hxclients.view({'user': 'a', 'role': 'admin'}, {'Cookie': hxclients.COOKIE + '=999'}).all)   # deleted client
        self.role([], clients=[self.acme])
        v = hxclients.view(LIMITED, {})
        self.assertEqual((v.allowed, v.limited), ({'FS01', 'FS02'}, True))
        # the switcher cannot widen a limited role
        v = hxclients.view(LIMITED, {'Cookie': '%s=%d' % (hxclients.COOKIE, self.beta)})
        self.assertEqual(v.allowed, {'FS01', 'FS02'})
        self.assertTrue(v.denied('/api/proxmox/x', ('/api/status',)))
        self.assertFalse(v.denied('/updates/command/patches/api/state', ('/updates/command/patches/*',)))

    def test_restrict_fleet_and_lists(self):
        self.role([], clients=[self.acme])
        v = hxclients.view(LIMITED, {})
        fleet = {'counts': {'current': 3, 'outdated': 1, 'total': 4, 'enrolled': 4, 'online': 4, 'outstanding': 1},
                 'agents': [{'name': 'FS01', 'status': 'current', 'enrolled': True, 'online': True},
                            {'name': 'DC01', 'status': 'current', 'enrolled': True, 'online': True},
                            {'name': 'WEB01', 'status': 'outdated', 'enrolled': True, 'online': False}]}
        out = hxclients.restrict(fleet, v, 'fleet')
        self.assertEqual([a['name'] for a in out['agents']], ['FS01'])
        self.assertEqual(out['counts']['total'], 1)
        self.assertEqual(out['counts']['outdated'], 0)
        self.assertTrue(out['client_view']['limited'])
        # dicts keyed by device, plain lists of names, and items whose devices all belong to others
        data = {'per': {'FS02': 1, 'DC01': 2}, 'names': ['DC01', 'FS01', 'not-a-device'],
                'groups': [{'name': 'Mixed', 'members': ['FS01', 'DC01']}, {'name': 'Theirs', 'members': ['DC01']}, {'name': 'Empty', 'members': []}],
                'software': [{'name': 'OpenSSL'}]}
        out = hxclients.restrict(data, v)
        self.assertEqual(out['per'], {'FS02': 1})
        self.assertEqual(out['names'], ['FS01', 'not-a-device'])
        self.assertEqual([g['name'] for g in out['groups']], ['Mixed', 'Empty'])
        self.assertEqual(out['groups'][0]['members'], ['FS01'])
        self.assertEqual(out['software'], [{'name': 'OpenSSL'}])

    def test_restrict_vulnerabilities_recounts(self):
        self.role([], clients=[self.beta])
        v = hxclients.view(LIMITED, {})
        vulns = {'summary': {'cves': 2, 'critical': 1, 'high': 1, 'hosts_affected': 2, 'findings': 3},
                 'cves': [{'cve': 'CVE-2024-0001', 'level': 'critical', 'hosts': [{'host': 'FS01', 'accepted': None}]},
                          {'cve': 'CVE-2024-0002', 'level': 'high', 'hosts': [{'host': 'FS01', 'accepted': None}, {'host': 'DC01', 'accepted': None}]}],
                 'hosts': {'FS01': {'open': 2}, 'DC01': {'open': 1}}, 'resolved': [{'host': 'FS02', 'cve': 'CVE-2023-1'}], 'nas': {'x': 1}}
        out = hxclients.restrict(vulns, v, 'vulnerabilities')
        self.assertEqual([c['cve'] for c in out['cves']], ['CVE-2024-0002'])
        self.assertEqual(out['summary']['cves'], 1)
        self.assertEqual(out['summary']['critical'], 0)
        self.assertEqual(out['summary']['findings'], 1)
        self.assertEqual(out['summary']['hosts_affected'], 1)
        self.assertEqual(out['resolved'], [])
        self.assertNotIn('nas', out)

    def test_restrict_checks_recounts_and_compliance(self):
        self.role([], clients=[self.acme])
        v = hxclients.view(LIMITED, {})
        checks = {'sampled': 1, 'summary': {'devices': 3},
                  'hosts': [{'name': 'FS01', 'state': 'current', 'score': 50, 'checks': {'WIN-1': {'result': 'pass'}, 'WIN-2': {'result': 'fail'}}},
                            {'name': 'DC01', 'state': 'current', 'score': 0, 'checks': {'WIN-1': {'result': 'fail'}, 'WIN-2': {'result': 'fail'}}}],
                  'checks': [{'id': 'WIN-1', 'severity': 'high', 'passed': 1, 'failed': ['DC01'], 'accepted': []},
                             {'id': 'WIN-2', 'severity': 'high', 'passed': 0, 'failed': ['FS01', 'DC01'], 'accepted': []}],
                  'compliance': {'old': True}}
        with mock.patch.dict('os.environ', {'HX_OPS_ROOT': str(self.dir)}):
            out = hxclients.restrict(checks, v, 'checks')
        self.assertEqual([h['name'] for h in out['hosts']], ['FS01'])
        self.assertEqual([c['id'] for c in out['checks']], ['WIN-1', 'WIN-2'])   # WIN-1 lost its only failure, still listed
        self.assertEqual(out['checks'][0]['failed'], [])
        self.assertEqual(out['summary']['devices'], 1)
        self.assertEqual(out['summary']['failures'], 1)
        self.assertEqual(out['summary']['score'], 50)
        self.assertIn('cis8', out['compliance'])

    def test_restrict_status_hides_server_parts_from_limited_roles(self):
        self.role([], clients=[self.acme])
        status = {'servers': [{'name': 'FS01'}, {'name': 'DC01'}], 'cluster': {'nodes': 3}, 'events': [{'subject': 'x'}], 'npm': {'a': 1}}
        out = hxclients.restrict(status, hxclients.view(LIMITED, {}), 'status')
        self.assertEqual(out['servers'], [{'name': 'FS01'}])
        self.assertEqual((out['cluster'], out['events'], out['npm']), ({}, [], {}))
        # the switcher (an administrator) keeps the whole-server parts
        out = hxclients.restrict(status, hxclients.view({'user': 'a', 'role': 'admin'}, {'Cookie': '%s=%d' % (hxclients.COOKIE, self.acme)}), 'status')
        self.assertEqual(out['cluster'], {'nodes': 3})


class Tokens(Base):
    def test_token_and_webhook_scope(self):
        self.assertEqual(hxapi.clean_scope({'clients': [self.beta, self.acme]}), {'clients': sorted([self.acme, self.beta])})
        with self.assertRaises(hxapi.Error):
            hxapi.clean_scope({'clients': []})
        self.assertEqual(hxapi.scope_hosts({'clients': [self.acme]}), {'FS01', 'FS02'})
        self.assertEqual(hxapi.scope_hosts({'clients': [404]}), set())
        self.assertEqual(hxapi.describe_scope({'clients': [2]}), 'Clients: #2')


class Reports(Base):
    def test_report_for_one_client(self):
        s = hxreports.Scope('client:%d' % self.acme)
        self.assertEqual(s.names, {'FS01', 'FS02'})
        self.assertTrue(s.has('fs01'))
        self.assertFalse(s.has('DC01'))
        self.assertEqual(s.label, 'Client "Acme" (2 devices)')
        with self.assertRaisesRegex(hxreports.Error, 'no longer exists'):
            hxreports.Scope('client:404')
        with mock.patch.object(hxreports, 'DB', self.dir / 'reports.sqlite3'):
            hxreports.apply('save', {'schedule': {'name': 'Acme weekly', 'kinds': ['patch'], 'formats': ['pdf'], 'frequency': 'weekly',
                                                  'group': 'client:%d' % self.acme}}, 'ann')
            row = hxreports.schedules()[0]
            self.assertEqual((row['client_id'], row['group_id'], row['group_name']), (self.acme, None, 'Acme'))
            self.assertEqual(len(hxreports.snapshot()['clients']), 3)


class Services(unittest.TestCase):
    def test_routes_and_wiring(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        for route in ('/api/status', '/api/vulnerabilities', '/api/checks', '/api/clients'):
            self.assertIn("'%s'" % route, ops.split('CLIENT_ROUTES=')[1].split('\n')[0] + ops.split('CLIENT_ROUTES=')[1].split('\n')[1])
        self.assertNotIn('/api/proxmox', ops.split('CLIENT_ROUTES=')[1].split('HOST_ROUTES')[0])
        self.assertIn('hxclients.restrict(json.loads(raw),view,CLIENT_KINDS.get(u.path))', ops)
        self.assertIn("self.headers.get('X-HX-Clients')!='1'", ops)
        cmd = (ROOT / 'src/command/command.py').read_text()
        self.assertIn('self.hx_view.denied(p,CLIENT_ROUTES)', cmd)
        self.assertIn('hxclients.restrict(obj,self.hx_view)', cmd)
        self.assertNotIn("maintenance/", cmd.split('CLIENT_ROUTES=')[1].split('class Web')[0])
        uc = (ROOT / 'src/update-center/update_center.py').read_text()
        self.assertIn('hxclients.view(actor, self.headers).limited', uc)
        ident = (ROOT / 'src/identity/identity.py').read_text()
        self.assertIn("a role limited to clients sees no other people", ident)
        self.assertIn("'clients':new['clients'] or 'all clients'", ident)

    def test_broker_denies_whole_server_pages(self):
        broker = (ROOT / 'src/remote/broker.py').read_text()
        self.assertIn("PREFIX='/updates/remote/'; PROXY=HXS.PROXY; PORT=8448; BIND=HXS.BIND\n", broker)
        block = broker.split("# HX CLIENTS 1.0: Script Library")[1].split('\nADMIN=')[0].split('\n', 1)[1]
        ns = {'PREFIX': '/updates/remote/'}
        exec(block, ns)
        denied = ns['client_denied']

        class V:
            limited = True
            def sees(self, h): return h == 'FS01'
        v = V()
        P = '/updates/remote/'
        self.assertFalse(denied(v, P + 'scripts/api/state', {}))
        self.assertFalse(denied(v, P + 'ws', {'host': 'FS01'}))
        self.assertTrue(denied(v, P + 'ws', {'host': 'DC01'}))
        self.assertFalse(denied(v, P + 'terminal.js', {}))
        for path in ('recordings', 'recordings/abc/meta', 'audit/sessions', 'sessions/policy', 'scripts/api/vault', 'scripts/api/script/delete'):
            self.assertTrue(denied(v, P + path, {}), path)
        v.limited = False
        self.assertFalse(denied(v, P + 'recordings', {}))

    def test_siem_tags_client(self):
        sys.path.insert(0, str(ROOT / 'src' / 'command'))
        import siem_export
        siem_export._CLIENTS.update(at=9e18, map={'FS01': (2, None)}, names={1: 'Default', 2: 'Acme'})
        try:
            ev = siem_export.tag_client({'ext': {'dhost': 'FS01'}, 'fields': {'device': 'FS01'}})
            self.assertEqual((ev['ext']['cs6'], ev['fields']['client']), ('Acme', 'Acme'))
            self.assertEqual(siem_export.tag_client({'ext': {}, 'fields': {}}), {'ext': {}, 'fields': {}})
        finally:
            siem_export._CLIENTS.update(at=0, map={}, names={})

    def test_page(self):
        html = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('<section id="clients" class="page" hidden>', html)
        self.assertIn('<a href="#clients" data-tab="clients">', html)
        self.assertIn('/clients.js?v=1.0.0', html)
        js = (ROOT / 'src/ops/web/clients.js').read_text()
        self.assertIn("'X-HX-Clients': '1'", js)
        self.assertIn('__Host-hxclient', js)
        self.assertGreaterEqual(js.count("'data-hx-change': true"), 5)
        roles = (ROOT / 'src/identity/roles.js').read_text()
        self.assertIn("input[name=role-clients]:checked", roles)
        if shutil.which('node'):
            for f in ('src/ops/web/clients.js', 'src/identity/roles.js', 'src/ops/web/api.js', 'src/ops/web/reports.js'):
                subprocess.run(['node', '--check', str(ROOT / f)], check=True)


if __name__ == '__main__':
    unittest.main()
