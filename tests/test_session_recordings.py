"""HX SESSION RECORDINGS 1.0: Security > Session recordings, keeping recordings for an audit, and sharing them with a
client's portal (the portal's side is in test_portal.py)."""
import asyncio, importlib, json, os, pathlib, re, stat, sys, tempfile, time, unittest
from unittest import mock
from helpers import ROOT, load_settings
try:
    import aiohttp
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
except ImportError:
    aiohttp = None

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
import session_policy as P
import session_record as R
import hxrecshare as S


def policy(**rec):
    d = P.defaults()
    d['recording'].update(enabled=True, **rec)
    return d


def recording(d, sid, host='FS01', kind='desktop', age_days=0, size=1000):
    r = R.Recorder(sid, kind, host, 'ann', 10, d)
    r.add(R.OUTPUT if kind == 'terminal' else 4, b'x' * size)
    r.close()
    if age_days:
        m = json.loads((d / (sid + '.json')).read_text())
        m['start'] = time.time() - age_days * 86400
        (d / (sid + '.json')).write_text(json.dumps(m))
    return R.info(sid, d)


class Keep(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())

    def test_kept_recordings_survive_retention_and_delete(self):
        recording(self.dir, '%016x' % 1, age_days=40)
        recording(self.dir, '%016x' % 2, age_days=40)
        k = R.keep('%016x' % 1, 'ann', 'Audit 2026-Q4', self.dir)
        self.assertEqual((k['by'], k['reason']), ('ann', 'Audit 2026-Q4'))
        self.assertEqual(oct((self.dir / ('%016x.keep' % 1)).stat().st_mode & 0o777), '0o600')
        self.assertEqual(R.info('%016x' % 1, self.dir)['kept']['reason'], 'Audit 2026-Q4')
        self.assertIsNone(R.info('%016x' % 2, self.dir)['kept'])
        self.assertEqual(R.prune(policy(retention_days=30), None, self.dir), ['%016x' % 2])
        self.assertFalse(R.delete('%016x' % 1, self.dir))
        self.assertTrue(R.release('%016x' % 1, self.dir))
        self.assertFalse(R.release('%016x' % 1, self.dir))
        self.assertTrue(R.delete('%016x' % 1, self.dir))
        self.assertEqual(R.listing(self.dir), [])

    def test_kept_recordings_count_toward_the_total_but_are_never_pruned_for_it(self):
        recording(self.dir, '%016x' % 1, age_days=3, size=600 * 1024)
        recording(self.dir, '%016x' % 2, age_days=2, size=600 * 1024)
        R.keep('%016x' % 1, 'ann', '', self.dir)
        p = policy(); p['recording']['max_total_gb'] = 1 / 1024   # 1 MB: the two recordings together are over it
        self.assertEqual(R.prune(p, None, self.dir), ['%016x' % 2])
        self.assertEqual([x['id'] for x in R.listing(self.dir)], ['%016x' % 1])

    def test_bad_ids_and_unknown_recordings(self):
        for sid in ('../x', None, 'ABCDEF0123456789'):
            self.assertIsNone(R.keep(sid, 'ann', '', self.dir))
            self.assertFalse(R.release(sid, self.dir))
            self.assertIsNone(R.kept(sid, self.dir))
        self.assertIsNone(R.keep('%016x' % 9, 'ann', '', self.dir))   # no such recording


class Share(unittest.TestCase):
    def setUp(self):
        self.rec = pathlib.Path(tempfile.mkdtemp())
        self.out = pathlib.Path(tempfile.mkdtemp())

    def share(self, sid='%016x' % 1, **kw):
        meta = R.info(sid, self.rec) or recording(self.rec, sid)
        args = dict(client=2, client_name='Acme', actor='ann', days=30, note='Printer fix', directory=self.out)
        args.update(kw)
        return S.share(meta, self.rec / (sid + '.hxrec'), **args)

    def test_copy_entry_and_modes(self):
        e = self.share()
        sid = '%016x' % 1
        self.assertEqual((e['host'], e['client'], e['client_name'], e['shared_by'], e['note']), ('FS01', 2, 'Acme', 'ann', 'Printer fix'))
        self.assertAlmostEqual(e['expires'] - e['shared_at'], 30 * 86400, delta=1)
        self.assertEqual((self.out / (sid + '.hxrec')).read_bytes(), (self.rec / (sid + '.hxrec')).read_bytes())
        for name in (sid + '.hxrec', sid + '.json'):
            self.assertEqual(stat.S_IMODE((self.out / name).stat().st_mode), 0o640, name)
        self.assertEqual(S.get(sid, self.out)['note'], 'Printer fix')
        self.assertEqual(S.file(sid, self.out), self.out / (sid + '.hxrec'))
        self.assertFalse([p for p in self.out.iterdir() if p.name.startswith('.')])   # no temporary files left

    def test_portal_sees_only_its_client_its_devices_and_unexpired_shares(self):
        self.share('%016x' % 1)
        self.share('%016x' % 2, client=3, client_name='Beta')
        recording(self.rec, '%016x' % 3, host='FS02')
        self.share('%016x' % 3, days=1)
        now = time.time()
        self.assertEqual([e['id'] for e in S.for_client(2, {'fs01', 'FS02'}, now, self.out)], ['%016x' % 3, '%016x' % 1])
        self.assertEqual([e['id'] for e in S.for_client(2, {'FS02'}, now, self.out)], ['%016x' % 3])   # FS01 moved to another client
        self.assertEqual([e['id'] for e in S.for_client(2, {'FS01', 'FS02'}, now + 2 * 86400, self.out)], ['%016x' % 1])
        self.assertEqual(S.for_client(4, {'FS01'}, now, self.out), [])

    def test_validation(self):
        sid = '%016x' % 1
        meta = recording(self.rec, sid)
        for kw, msg in (({'days': 0}, '1 to 365'), ({'days': 366}, '1 to 365'), ({'days': '30'}, '1 to 365'),
                        ({'client': 0}, 'client'), ({'client': '2'}, 'client'), ({'note': 'x' * 501}, '500')):
            with self.assertRaisesRegex(S.Error, msg):
                self.share(**kw)
        with self.assertRaisesRegex(S.Error, 'still being recorded'):
            S.share(dict(meta, open=True), self.rec / (sid + '.hxrec'), 2, 'Acme', 'ann', directory=self.out)
        with self.assertRaisesRegex(S.Error, 'Unknown'):
            S.share({'id': '../x'}, self.rec / (sid + '.hxrec'), 2, 'Acme', 'ann', directory=self.out)
        self.assertEqual(S.entries(self.out), [])

    def test_sharing_again_only_changes_the_entry(self):
        self.share(note='first')
        before = (self.out / ('%016x.hxrec' % 1)).stat().st_ino
        e = self.share(note='second', days=90)
        self.assertEqual(e['note'], 'second')
        self.assertEqual((self.out / ('%016x.hxrec' % 1)).stat().st_ino, before)

    def test_unshare_and_prune(self):
        self.share('%016x' % 1)
        self.share('%016x' % 2)
        self.share('%016x' % 3, days=1)
        (self.out / ('%016x.hxrec' % 7)).write_bytes(b'orphan')   # an interrupted share
        self.assertTrue(S.unshare('%016x' % 1, self.out))
        self.assertFalse(S.unshare('%016x' % 1, self.out))
        self.assertFalse(S.unshare('../x', self.out))
        gone = S.prune(lambda sid: sid != '%016x' % 2, time.time() + 2 * 86400, self.out)
        self.assertEqual(sorted(gone), ['%016x' % 2, '%016x' % 3])
        self.assertEqual(list(self.out.iterdir()), [])

    def test_a_failed_copy_leaves_no_entry(self):
        sid = '%016x' % 1
        meta = recording(self.rec, sid)
        with self.assertRaises(OSError):
            S.share(meta, self.rec / 'missing.hxrec', 2, 'Acme', 'ann', directory=self.out)
        self.assertEqual(list(self.out.iterdir()), [])


@unittest.skipUnless(aiohttp, 'aiohttp not installed')
class Broker(unittest.TestCase):
    """The Remote broker's recording routes (the guard, roles and audit middleware are tested elsewhere)."""

    def setUp(self):
        load_settings({})
        sys.modules.pop('broker', None)
        self.b = importlib.import_module('broker')
        self.rec = pathlib.Path(tempfile.mkdtemp())
        self.out = pathlib.Path(tempfile.mkdtemp())
        self.admin = True
        self.patches = [mock.patch.object(R, 'DIR', self.rec), mock.patch.object(S, 'DIR', self.out),
                        mock.patch.object(self.b.hxclients, 'mapping', lambda c=None: {'FS01': (2, None)}),
                        mock.patch.object(self.b.hxclients, 'names', lambda: {1: 'Default', 2: 'Acme'}),
                        mock.patch.object(self.b, 'ops_identity', lambda h: {'user': 'ann', 'role': 'admin' if self.admin else 'readonly'})]
        for x in self.patches:
            x.start()
        recording(self.rec, '%016x' % 1, host='FS01')
        recording(self.rec, '%016x' % 2, host='WS01', kind='terminal')

    def tearDown(self):
        for x in self.patches:
            x.stop()

    def calls(self, steps):
        async def go():
            br = self.b.Broker()
            app = web.Application(client_max_size=4096)
            app.router.add_get('/r', br.recordings)
            for name, fn in (('keep', br.recording_keep), ('share', br.recording_share), ('delete', br.recording_delete)):
                app.router.add_post('/r/{sid}/' + name, fn)
            app.router.add_get('/r/{sid}/meta', br.recording_meta)
            async with TestClient(TestServer(app)) as c:
                out = []
                for path, body in steps:
                    r = await (c.get(path) if body is None else c.post(path, json=body))
                    text = await r.text()
                    try:
                        out.append((r.status, json.loads(text)))
                    except ValueError:
                        out.append((r.status, text))
                return out
        return asyncio.run(go())

    def test_list_keep_share_delete(self):
        a, b = '%016x' % 1, '%016x' % 2
        (st, d), = self.calls([('/r', None)])
        rows = {x['id']: x for x in d['recordings']}
        self.assertEqual((rows[a]['client'], rows[a]['client_name'], rows[b]['client_name']), (2, 'Acme', 'Default'))
        self.assertIsNone(rows[a]['shared'])
        out = self.calls([('/r/%s/keep' % a, {'keep': True, 'reason': 'Audit'}), ('/r/%s/delete' % a, {}),
                          ('/r/%s/share' % a, {'share': True, 'days': 7, 'note': 'Fix'}), ('/r/%s/meta' % a, None), ('/r', None)])
        self.assertEqual(out[0][1]['kept']['reason'], 'Audit')
        self.assertEqual(out[1][0], 409)                          # kept: cannot be deleted
        self.assertEqual((out[2][0], out[2][1]['shared']['client']), (200, 2))
        self.assertEqual(out[3][1]['shared']['note'], 'Fix')
        row = [x for x in out[4][1]['recordings'] if x['id'] == a][0]
        self.assertTrue(row['kept'] and row['shared'])
        self.assertTrue((self.out / (a + '.hxrec')).is_file())
        out = self.calls([('/r/%s/keep' % a, {'keep': False}), ('/r/%s/delete' % a, {}), ('/r/%s/share' % a, {'days': 0})])
        self.assertEqual([x[0] for x in out], [200, 200, 404])
        self.assertEqual(list(self.out.iterdir()), [])          # deleting the recording ended the share
        out = self.calls([('/r/%s/share' % b, {'days': 400}), ('/r/%s/keep' % b, {'keep': 'yes'}), ('/r/%s/share' % b, {'share': False})])
        self.assertEqual([x[0] for x in out], [400, 400, 200])

    def test_administrators_only(self):
        self.admin = False
        out = self.calls([('/r', None), ('/r/%016x/keep' % 1, {'keep': True}), ('/r/%016x/share' % 1, {'days': 7}), ('/r/%016x/delete' % 1, {})])
        self.assertEqual([x[0] for x in out], [403, 403, 403, 403])
        self.assertEqual(list(self.out.iterdir()), [])


class Wiring(unittest.TestCase):
    def test_broker_routes_are_admin_only(self):
        src = (ROOT / 'src/remote/broker.py').read_text()
        for route in ("recordings/{sid}/keep',self.recording_keep", "recordings/{sid}/share',self.recording_share"):
            self.assertIn(route, src)
        for fn in ('recording_body', 'recordings', 'recording_meta', 'recording_delete'):
            body = src.split(' async def %s(self,r):' % fn, 1)[1].split('\n async def', 1)[0]
            self.assertIn('self.admin_only(r)', body, fn)
        self.assertIn('hxrecshare.unshare,sid', src.split('async def recording_delete', 1)[1].split('async def', 1)[0])
        self.assertIn('hxrecshare.prune', src)
        sys.path.insert(0, str(ROOT / 'src' / 'identity'))
        import hxrbac
        for action in ('share', 'keep', 'delete'):
            self.assertEqual(hxrbac.classify('remote', '/updates/remote/recordings/0123456789abcdef/' + action, {})[0], 'admin')

    def test_dashboard_page_and_navigation(self):
        html = (ROOT / 'src/ops/web/index.html').read_text()
        nav = html.split('id="hx-group-protection"', 1)[1].split('</div></div></div>', 1)[0]
        self.assertIn('<a href="#recordings" data-tab="recordings"><span>Session recordings</span></a>', nav)
        page = html.split('<section id="recordings" class="page" hidden>', 1)[1].split('</section>', 1)[0]
        self.assertEqual(page.count('class="pagehead"'), 1)   # one header card per page
        self.assertIn('src="/recordings.js', html)
        self.assertIn("FILES['/recordings.js']", (ROOT / 'src/ops/ops4.py').read_text())
        js = (ROOT / 'src/ops/web/recordings.js').read_text()
        self.assertIn("'/updates/remote/'", js)
        self.assertNotIn('innerHTML', js)

    def test_portal_and_player(self):
        self.assertIn('data-view="recordings"', (ROOT / 'src/ops/portal/web/index.html').read_text())
        self.assertIn("call('recordings')", (ROOT / 'src/ops/portal/web/portal.js').read_text())
        player = (ROOT / 'src/ops/portal/web/player.html').read_text()
        self.assertIn('data-portal="1"', player)
        for f in ('/portal/player.js', '/portal/xterm.js', '/portal/player.css'):
            self.assertIn(f, player)
        js = (ROOT / 'src/remote/player.js').read_text()
        self.assertIn("meta.can_delete===false", js)
        self.assertIn("portal?'/portal/':'/auth/'", js)

    def test_install_and_backup(self):
        prov = (ROOT / 'installer/provision.py').read_text()
        self.assertIn("VAR / 'shared-recordings': ('hxremote-native', 'hxops-portal', 0o2750)", prov)
        self.assertIn('/var/lib/hyperx-rmm/shared-recordings', (ROOT / 'packaging/systemd/hxremote-native.service').read_text())
        portal = (ROOT / 'packaging/systemd/hxportal.service').read_text()
        self.assertNotIn('shared-recordings', portal.split('InaccessiblePaths=', 1)[1].split('\n', 1)[0])
        self.assertIn('-/var/lib/hyperx-rmm/remote ', portal)   # the recordings themselves stay out of reach
        sys.path.insert(0, str(ROOT / 'src' / 'common'))
        import hxbackup
        self.assertTrue(hxbackup.excluded('var/lib/hyperx-rmm/shared-recordings/0123456789abcdef.hxrec'))

    def test_documented(self):
        doc = (ROOT / 'docs/REMOTE-ACCESS.md').read_text()
        for words in ('Security → Session recordings', 'Keep', 'client portal', 'Stop sharing'):
            self.assertIn(words, doc)
        self.assertIn('Recordings', (ROOT / 'docs/PORTAL.md').read_text())


if __name__ == '__main__':
    unittest.main()
