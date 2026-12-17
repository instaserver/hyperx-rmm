"""HX IT DOCS 1.0: knowledge base, client documents, checklists, the password vault, roles and the console wiring."""
import json, pathlib, secrets, shutil, sqlite3, tempfile, unittest
from unittest import mock
import helpers  # noqa: F401
from helpers import ROOT

import hxclients, hxgroups, hxitdocs, hxrbac  # noqa: E402

FLEET = {'schema': 1, 'agents': [{'name': n, 'kind': 'windows', 'os': ''} for n in ('FS01', 'FS02', 'DC01')]}
NOW = 1_800_000_000.0
HAVE_OPENSSL = bool(shutil.which('openssl'))


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        key = self.dir / 'itdocs.key'
        key.write_text(secrets.token_hex(32) + '\n')
        self.patches = [mock.patch.object(hxgroups, 'DB', self.dir / 'groups.sqlite3'),
                        mock.patch.object(hxgroups, 'FLEET', self.dir / 'fleet.json'),
                        mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'),
                        mock.patch.object(hxitdocs, 'DB', self.dir / 'itdocs' / 'itdocs.sqlite3'),
                        mock.patch.object(hxitdocs, 'KEY', key)]
        for p in self.patches:
            p.start()
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        self.acme = hxclients.apply('client_save', {'name': 'Acme'}, 'ann')['id']
        self.beta = hxclients.apply('client_save', {'name': 'Beta'}, 'ann')['id']
        hxclients.apply('assign', {'hosts': ['FS01', 'FS02'], 'client': self.acme}, 'ann')
        hxclients.apply('assign', {'hosts': ['DC01'], 'client': self.beta}, 'ann')
        self.audited = []

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def audit(self, ok=True):
        def f(actor, row, names):
            self.audited.append((actor, row['id'], row['title']))
            return ok
        return f

    def role(self, perms, clients=None, groups=None):
        hxrbac.ROLES_FILE.write_text(json.dumps({'roles': {'c00000001': {'name': 'Acme desk', 'description': '', 'permissions': perms,
                                                                        'groups': groups, 'clients': clients, 'approval': []}}, 'admin_approval': []}))
        return {'user': 'tech', 'role': 'custom', 'role_id': 'c00000001'}


class Articles(Base):
    def test_shared_and_client_articles_and_visibility(self):
        kb = hxitdocs.apply('article_save', {'title': 'Reset a VPN token', 'body': '# Steps\n1. Open the portal', 'tags': 'vpn, howto', 'folder': 'Network'}, 'ann @ 192.0.2.10')['id']
        ac = hxitdocs.apply('article_save', {'client': self.acme, 'title': 'Acme network', 'body': 'Router at 192.0.2.1'}, 'ann')['id']
        hxitdocs.apply('article_save', {'client': self.beta, 'title': 'Beta contacts', 'body': 'Call the front desk'}, 'ann')
        everyone = hxitdocs.snapshot()
        self.assertEqual(len(everyone['articles']), 3)
        self.assertNotIn('body', everyone['articles'][0])
        acme_only = hxitdocs.snapshot(clients={self.acme})
        self.assertEqual(sorted(a['id'] for a in acme_only['articles']), sorted([kb, ac]))   # shared + own client
        self.assertEqual(hxitdocs.snapshot(clients={self.acme}, article=kb)['article']['tags'], ['howto', 'vpn'])
        self.assertNotIn('article', hxitdocs.snapshot(clients={self.beta}, article=ac))
        self.assertEqual(everyone['folders'], ['Network'])

    def test_versions_and_restore(self):
        aid = hxitdocs.apply('article_save', {'title': 'Backups', 'body': 'v1'}, 'ann', now=NOW)['id']
        hxitdocs.apply('article_save', {'id': aid, 'title': 'Backups', 'body': 'v2'}, 'bob', now=NOW + 1)
        a = hxitdocs.snapshot(article=aid)['article']
        self.assertEqual((a['body'], len(a['revisions'])), ('v2', 1))
        hxitdocs.apply('article_restore', {'id': aid, 'revision': a['revisions'][0]['id']}, 'ann', now=NOW + 2)
        a = hxitdocs.snapshot(article=aid)['article']
        self.assertEqual((a['body'], len(a['revisions'])), ('v1', 2))
        for i in range(30):
            hxitdocs.apply('article_save', {'id': aid, 'title': 'Backups', 'body': 'v%d' % (i + 3)}, 'ann', now=NOW + 10 + i)
        self.assertEqual(len(hxitdocs.snapshot(article=aid)['article']['revisions']), hxitdocs.MAX_REVISIONS)

    def test_search_every_word(self):
        hxitdocs.apply('article_save', {'title': 'Printer setup', 'body': 'Add the printer by its IP address on floor two'}, 'ann')
        hxitdocs.apply('article_save', {'client': self.beta, 'title': 'Beta printers', 'body': 'Floor two printer is broken'}, 'ann')
        self.assertEqual(len(hxitdocs.search('printer two')), 2)
        self.assertEqual([a['title'] for a in hxitdocs.search('printer two', clients={self.acme})], ['Printer setup'])
        self.assertEqual(hxitdocs.search(''), [])

    def test_validation(self):
        bad = [({'title': ''}, 'Title is required'), ({'title': 'x', 'client': 999}, 'Unknown client'),
               ({'title': 'x', 'tags': ['bad tag!']}, 'A tag'), ({'title': 'x', 'body': 'a\x00b'}, 'not allowed'),
               ({'title': 'x', 'body': 'a' * (hxitdocs.MAX_BODY + 1)}, 'longer than')]
        for d, msg in bad:
            with self.assertRaisesRegex(hxitdocs.Error, msg):
                hxitdocs.apply('article_save', d, 'ann')
        with self.assertRaisesRegex(hxitdocs.Error, 'Unknown action'):
            hxitdocs.apply('nope', {}, 'ann')


class Checklists(Base):
    def test_run_saves_ticks_and_finishes(self):
        tid = hxitdocs.apply('template_save', {'name': 'New starter', 'steps': ['Create the account', '', 'Add the licence']}, 'ann')['id']
        rid = hxitdocs.apply('run_start', {'template': tid, 'device': 'fs01'}, 'ann', now=NOW)['id']
        run = hxitdocs.snapshot(run=rid)['run']
        self.assertEqual((run['client'], run['device'], run['total'], run['done']), (self.acme, 'FS01', 2, 0))
        hxitdocs.apply('run_tick', {'id': rid, 'step': 0, 'done': True}, 'bob @ 192.0.2.11', now=NOW + 60)
        r = hxitdocs.apply('run_tick', {'id': rid, 'step': 1, 'done': True}, 'ann', now=NOW + 120)
        self.assertEqual(r['finished'], NOW + 120)
        run = hxitdocs.snapshot(run=rid)['run']
        self.assertEqual(run['steps'][0]['by'], 'bob @ 192.0.2.11')
        hxitdocs.apply('run_tick', {'id': rid, 'step': 1, 'done': False}, 'ann', now=NOW + 180)
        self.assertIsNone(hxitdocs.snapshot(run=rid)['run']['finished'])
        # the template can change or go; the run keeps its own steps
        hxitdocs.apply('template_delete', {'id': tid}, 'ann')
        self.assertEqual(hxitdocs.snapshot(run=rid)['run']['total'], 2)

    def test_run_rules(self):
        acme_tpl = hxitdocs.apply('template_save', {'client': self.acme, 'name': 'Acme only', 'steps': 'One\nTwo'}, 'ann')['id']
        with self.assertRaisesRegex(hxitdocs.Error, 'another client'):
            hxitdocs.apply('run_start', {'template': acme_tpl, 'client': self.beta}, 'ann')
        with self.assertRaisesRegex(hxitdocs.Error, 'belongs to another client'):
            hxitdocs.apply('run_start', {'template': acme_tpl, 'client': self.acme, 'device': 'DC01'}, 'ann')
        with self.assertRaisesRegex(hxitdocs.Error, '1 to 100 steps'):
            hxitdocs.apply('template_save', {'name': 'Empty', 'steps': ['', ' ']}, 'ann')
        rid = hxitdocs.apply('run_start', {'template': acme_tpl, 'client': self.acme}, 'ann')['id']
        with self.assertRaisesRegex(hxitdocs.Error, 'Unknown step'):
            hxitdocs.apply('run_tick', {'id': rid, 'step': 5, 'done': True}, 'ann')
        self.assertEqual(hxitdocs.snapshot(clients={self.beta})['runs'], [])


@unittest.skipUnless(HAVE_OPENSSL, 'openssl is needed for the password vault')
class Passwords(Base):
    def add(self, **kw):
        d = {'client': self.acme, 'title': 'FS01 local admin', 'username': 'Administrator', 'password': 'S3cret!value', 'device': 'FS01'}
        d.update(kw)
        return hxitdocs.apply('password_save', d, 'ann @ 192.0.2.10', now=NOW)['id']

    def test_stored_encrypted_and_never_in_the_snapshot(self):
        pid = self.add()
        raw = (self.dir / 'itdocs' / 'itdocs.sqlite3').read_bytes()
        self.assertNotIn(b'S3cret!value', raw)
        snap = json.dumps(hxitdocs.snapshot())
        self.assertNotIn('S3cret!value', snap)
        p = hxitdocs.snapshot()['passwords'][0]
        self.assertEqual((p['id'], p['username'], p['has_password'], p['reveals']), (pid, 'Administrator', True, 0))

    def test_reveal_is_audited_first(self):
        pid = self.add()
        r = hxitdocs.apply('password_reveal', {'id': pid}, 'bob @ 192.0.2.11', audit=self.audit(), now=NOW + 5)
        self.assertEqual(r['password'], 'S3cret!value')
        self.assertEqual(self.audited, [('bob @ 192.0.2.11', pid, 'FS01 local admin')])
        p = hxitdocs.snapshot()['passwords'][0]
        self.assertEqual((p['reveals'], p['revealed_by'], p['revealed']), (1, 'bob @ 192.0.2.11', NOW + 5))
        with self.assertRaisesRegex(hxitdocs.Error, 'audit log did not confirm'):
            hxitdocs.apply('password_reveal', {'id': pid}, 'bob', audit=self.audit(ok=False))
        self.assertEqual(hxitdocs.snapshot()['passwords'][0]['reveals'], 1)

    def test_change_keeps_or_replaces_the_value(self):
        pid = self.add(rotate_days=30)
        hxitdocs.apply('password_save', {'id': pid, 'client': self.acme, 'device': 'FS01', 'title': 'Renamed', 'username': 'admin', 'rotate_days': 30}, 'ann', now=NOW + 10)
        self.assertEqual(hxitdocs.apply('password_reveal', {'id': pid}, 'ann', audit=self.audit())['password'], 'S3cret!value')
        p = hxitdocs.snapshot(now=NOW + 31 * 86400)['passwords'][0]
        self.assertTrue(p['due'])
        hxitdocs.apply('password_save', {'id': pid, 'client': self.acme, 'device': 'FS01', 'title': 'Renamed', 'password': 'n3w', 'rotate_days': 30}, 'ann', now=NOW + 31 * 86400)
        self.assertEqual(hxitdocs.apply('password_reveal', {'id': pid}, 'ann', audit=self.audit())['password'], 'n3w')
        self.assertFalse(hxitdocs.snapshot(now=NOW + 32 * 86400)['passwords'][0]['due'])

    def test_tampering_and_wrong_key_are_refused(self):
        a, b = self.add(), self.add(title='Second', password='other')
        c = sqlite3.connect(hxitdocs.DB)
        row = c.execute('SELECT salt, ct, mac FROM passwords WHERE id=?', (b,)).fetchone()
        c.execute('UPDATE passwords SET salt=?, ct=?, mac=? WHERE id=?', (*row, a))   # move another value onto this entry
        c.commit(); c.close()
        with self.assertRaisesRegex(hxitdocs.Error, 'damaged or was changed'):
            hxitdocs.apply('password_reveal', {'id': a}, 'ann', audit=self.audit())
        self.assertEqual([x[0] for x in hxitdocs.check()], [a])
        hxitdocs.KEY.write_text(secrets.token_hex(32))
        with self.assertRaisesRegex(hxitdocs.Error, 'does not belong'):
            hxitdocs.apply('password_reveal', {'id': b}, 'ann', audit=self.audit())
        self.assertIn('does not belong', hxitdocs.pair_problem(hxitdocs.KEY, hxitdocs.DB))
        self.assertEqual(self.audited, [])

    def test_validation(self):
        bad = [({'password': ''}, 'Enter the password'), ({'url': 'javascript:alert(1)'}, 'Use an http'),
               ({'url': 'https://user:pw@fs01.example.com'}, 'user name in its own field'),
               ({'device': 'DC01'}, 'belongs to another client'), ({'client': None}, 'cannot be tied to a device'),
               ({'rotate_days': -1}, 'Rotation'), ({'password': 'a\nb'}, 'not allowed')]
        for kw, msg in bad:
            with self.assertRaisesRegex(hxitdocs.Error, msg):
                self.add(**kw)

    def test_missing_key(self):
        hxitdocs.KEY.unlink()
        with self.assertRaisesRegex(hxitdocs.Error, 'key is missing'):
            self.add()


class Roles(Base):
    def test_classify(self):
        self.assertEqual(hxrbac.classify('ops', '/api/itdocs', {'action': 'password_reveal'}), ('passwords', hxrbac.STOP))
        for a in hxitdocs.PASSWORD_ACTIONS:
            self.assertEqual(hxrbac.classify('ops', '/api/itdocs', {'action': a}), ('passwords.edit', hxrbac.STOP))
        for a in hxitdocs.DOC_ACTIONS:
            self.assertEqual(hxrbac.classify('ops', '/api/itdocs', {'action': a}), ('itdocs', hxrbac.STOP))
        for p in ('itdocs', 'passwords', 'passwords.edit'):
            self.assertEqual(hxrbac.PERMISSIONS[p][1], 'device')
        self.assertIn('passwords', hxrbac.APPROVABLE)

    def test_gate(self):
        s = self.role(['itdocs'], clients=[self.acme])
        self.assertIsNone(hxrbac.gate(s, 'ops', '/api/itdocs', {'action': 'article_save'}))
        self.assertEqual(hxrbac.gate(s, 'ops', '/api/itdocs', {'action': 'password_reveal', 'id': 1}).status, 403)
        viewer = {'user': 'v', 'role': 'viewer'}
        for a in ('article_save', 'password_reveal', 'password_save'):
            self.assertEqual(hxrbac.gate(viewer, 'ops', '/api/itdocs', {'action': a}).status, 403)
        self.assertIsNone(hxrbac.gate({'user': 'a', 'role': 'admin'}, 'ops', '/api/itdocs', {'action': 'password_reveal', 'id': 1}))

    def test_client_limited_role(self):
        scope = hxitdocs.scope_of(self.role(['itdocs', 'passwords', 'passwords.edit'], clients=[self.acme]))
        self.assertFalse(scope.whole)
        hxitdocs.apply('article_save', {'client': self.acme, 'title': 'Ours'}, 'tech', scope)
        with self.assertRaisesRegex(hxitdocs.Error, 'does not cover this client'):
            hxitdocs.apply('article_save', {'client': self.beta, 'title': 'Theirs'}, 'tech', scope)
        with self.assertRaisesRegex(hxitdocs.Error, 'Shared items'):
            hxitdocs.apply('article_save', {'title': 'Knowledge base'}, 'tech', scope)
        shared = hxitdocs.apply('template_save', {'name': 'Site visit', 'steps': ['Check the UPS']}, 'ann')['id']
        hxitdocs.apply('run_start', {'template': shared, 'client': self.acme}, 'tech', scope)   # shared checklists run for own clients
        with self.assertRaisesRegex(hxitdocs.Error, 'Shared items'):
            hxitdocs.apply('template_delete', {'id': shared}, 'tech', scope)

    @unittest.skipUnless(HAVE_OPENSSL, 'openssl is needed for the password vault')
    def test_client_limited_passwords(self):
        theirs = hxitdocs.apply('password_save', {'client': self.beta, 'title': 'Beta DC', 'password': 'x1'}, 'ann')['id']
        shared = hxitdocs.apply('password_save', {'title': 'Registrar', 'password': 'x2'}, 'ann')['id']
        scope = hxitdocs.scope_of(self.role(['passwords'], clients=[self.acme]))
        for pid in (theirs, shared):
            with self.assertRaises(hxitdocs.Error):
                hxitdocs.apply('password_reveal', {'id': pid}, 'tech', scope, audit=self.audit())
        self.assertEqual(self.audited, [])
        # a client-limited view never lists shared passwords, nor other clients' passwords
        self.assertEqual(hxitdocs.snapshot(clients={self.acme})['passwords'], [])
        self.assertEqual({p['id'] for p in hxitdocs.snapshot()['passwords']}, {theirs, shared})

    @unittest.skipUnless(HAVE_OPENSSL, 'openssl is needed for the password vault')
    def test_group_scoped_role_only_its_devices(self):
        g = hxgroups.apply('group_save', {'name': 'File servers', 'kind': 'static', 'members': ['FS01']}, 'ann')['id']
        mine = hxitdocs.apply('password_save', {'client': self.acme, 'device': 'FS01', 'title': 'FS01', 'password': 'a'}, 'ann')['id']
        other = hxitdocs.apply('password_save', {'client': self.acme, 'device': 'FS02', 'title': 'FS02', 'password': 'b'}, 'ann')['id']
        loose = hxitdocs.apply('password_save', {'client': self.acme, 'title': 'Acme Wi-Fi', 'password': 'c'}, 'ann')['id']
        scope = hxitdocs.scope_of(self.role(['passwords'], groups=[g]))
        self.assertEqual(hxitdocs.apply('password_reveal', {'id': mine}, 'tech', scope, audit=self.audit())['password'], 'a')
        for pid in (other, loose):
            with self.assertRaises(hxitdocs.Error):
                hxitdocs.apply('password_reveal', {'id': pid}, 'tech', scope, audit=self.audit())
        marks = {p['id']: p['can_reveal'] for p in hxitdocs.snapshot(reveal=scope)['passwords']}
        self.assertEqual(marks, {mine: True, other: False, loose: False})


class Wiring(unittest.TestCase):
    def test_console_routes(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("if self.path=='/api/itdocs': self.itdocs_post(actor)", ops)
        routes = ops[ops.index('CLIENT_ROUTES='):ops.index('HOST_ROUTES=')]
        self.assertIn("'/api/itdocs'", routes)
        self.assertIn("'/api/itdocs/search'", routes)
        post = ops[ops.index('    def itdocs_post(self,actor):'):ops.index('    def incidents_post(self,actor):')]
        for needle in ('X-HX-ITDocs', 'hxitdocs.scope_of(actor)', 'HXS.OPS_URL', "'password'"):
            self.assertIn(needle, post)
        html = (ROOT / 'src/ops/web/index.html').read_text()
        for needle in ('data-tab="itdocs"', 'id="it-root"', '/itdocs.js', '/itdocs.css'):
            self.assertIn(needle, html)
        js = (ROOT / 'src/ops/web/itdocs.js').read_text()
        self.assertNotIn('innerHTML', js)
        self.assertNotIn('localStorage', js)   # a revealed password stays in memory only

    def test_dashboard_may_write_the_store_and_read_the_key(self):
        unit = (ROOT / 'packaging/systemd/hyperx-rmm-ops.service').read_text()
        self.assertIn('hxops-itdocs', unit)
        self.assertIn('ReadWritePaths=/var/lib/hyperx-rmm/itdocs', unit)
        import provision
        self.assertIn('hxops-itdocs', provision.GROUPS)
        self.assertEqual(provision.DIRS[provision.VAR / 'itdocs'], ('root', 'hxops-itdocs', 0o2770))
        self.assertEqual(provision.DIRS[provision.ETC / 'itdocs'], ('root', 'hxops-itdocs', 0o750))
        self.assertIn("'itdocs.key'", (ROOT / 'installer/provision.py').read_text())
        self.assertTrue((ROOT / 'packaging/bin/hxitdocs').exists())


if __name__ == '__main__':
    unittest.main()
