"""HX RMM LICENSE 1.0: signed leases, what a license allows (limits, grace periods, clock changes), the enrollment gate
the Sentinel receiver reads, the calls to the license server and the License page's API."""
import base64, importlib, json, os, pathlib, shutil, sys, tempfile, time, unittest
from unittest import mock
import helpers

sys.path.insert(0, str(helpers.ROOT / 'src/licensing'))
sys.path.insert(0, str(helpers.ROOT / 'src/ops/sentinel'))

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except ImportError:   # pragma: no cover
    Ed25519PrivateKey = None

DAY = 86400
IID = 'a' * 32
OTHER = 'b' * 32
KEY = 'HX-7K3QM-ABCDE-FGHJK-MNPQR-STVWX'
NOW = 1_800_000_000


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def iso(t):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))


@unittest.skipUnless(Ed25519PrivateKey, 'python3-cryptography is needed')
class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv = Ed25519PrivateKey.from_private_bytes(b'\x01' * 32)
        raw = cls.priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        cls.pub = base64.b64encode(raw).decode()

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        os.environ['HXRMM_LICENSE_DIR'] = str(self.dir / 'etc')
        sys.modules.pop('hxlicense', None)
        self.L = importlib.import_module('hxlicense')
        self.L.KEYS = {'hxl-test': self.pub}
        self.L.FLEET = self.dir / 'agent-fleet.json'
        self.L.REGISTRY = self.dir / 'authorized_keys'
        (self.dir / 'sentinel').mkdir()
        self.L.GATE = self.dir / 'sentinel' / 'license.json'
        self.L.VERSION_FILE = self.dir / 'VERSION'
        self.L.VERSION_FILE.write_text('2.0.0-Build016\n')

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        os.environ.pop('HXRMM_LICENSE_DIR', None)
        sys.modules.pop('hxlicense', None)

    def token(self, kid='hxl-test', priv=None, **over):
        p = {'v': 1, 'kind': 'lease', 'kid': kid, 'license_id': 'lic_0123456789abcdef', 'instance_id': IID, 'customer': 'Example Ltd',
             'plan': 'paid', 'status': 'active', 'device_limit': 200, 'free_device_limit': 50, 'license_expires': iso(NOW + 300 * DAY),
             'grace_days': 45, 'over_limit_grace_days': 14, 'issued_at': iso(NOW), 'lease_expires': iso(NOW + 3 * DAY), 'updates': True}
        p.update(over)
        p = {k: v for k, v in p.items() if v is not ...}
        payload = json.dumps(p).encode()
        sig = (priv or self.priv).sign(b'hxrmm-license-lease\n' + payload)
        return 'hxl1.%s.%s' % (b64url(payload), b64url(sig))

    def lease(self, **over):
        return self.L.verify(self.token(**over))

    def fleet(self, n, now=NOW, old=0, waiting=0, kind='windows'):
        agents = [{'name': 'PC%03d' % i, 'kind': kind, 'enrolled': True, 'last_seen': now - 3600} for i in range(n)]
        agents += [{'name': 'OLD%03d' % i, 'kind': 'linux', 'enrolled': True, 'last_seen': now - 40 * DAY} for i in range(old)]
        agents += [{'name': 'NEW%03d' % i, 'kind': 'macos', 'enrolled': True, 'last_seen': None} for i in range(waiting)]
        agents += [{'name': 'EXPECTED', 'kind': 'linux', 'enrolled': False, 'last_seen': None}]
        self.L.FLEET.write_text(json.dumps({'schema': 1, 'collection_ok': True, 'agents': agents}))
        self.L.REGISTRY.write_text(''.join('restrict,command="x" ssh-ed25519 AAAA sentinel-agent\n' for _ in range(n + old + waiting)))


class Lease(Base):
    def test_valid_lease(self):
        p = self.lease()
        self.assertEqual((p['plan'], p['device_limit'], p['customer']), ('paid', 200, 'Example Ltd'))
        self.assertEqual(p['_lease_expires'] - p['_issued'], 3 * DAY)

    def test_refuses_bad_signatures_and_fields(self):
        good = self.token()
        head, payload, sig = good.split('.')
        other = Ed25519PrivateKey.from_private_bytes(b'\x02' * 32)
        bad = {
            'other key': self.token(priv=other),
            'unknown kid': self.token(kid='hxl-9'),
            'tampered payload': '.'.join((head, b64url(json.dumps({'v': 1, 'kid': 'hxl-test', 'device_limit': 10 ** 6}).encode()), sig)),
            'not a token': 'hello',
            'version': self.token(v=2),
            'plan': self.token(plan='enterprise'),
            'limit type': self.token(device_limit='200'),
            'negative limit': self.token(device_limit=-1),
            'instance': self.token(instance_id='XYZ'),
            'updates': self.token(updates='yes'),
            'times': self.token(lease_expires=iso(NOW - DAY)),
            'no zone': self.token(issued_at='2026-12-19T03:58:06'),
            'missing field': self.token(grace_days=...),
        }
        for name, tok in bad.items():
            with self.subTest(name):
                with self.assertRaises(self.L.Invalid):
                    self.L.verify(tok)

    def test_license_server_test_vector(self):
        # API.md's test vector, shared with the license server's own tests (seed 32 bytes of 0x01, kid hxl-test).
        self.assertEqual(self.pub, 'iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=')
        tok = ('hxl1.eyJjdXN0b21lciI6IkV4YW1wbGUgTHRkIiwiZGV2aWNlX2xpbWl0IjoxMDAsImZyZWVfZGV2aWNlX2xpbWl0Ijo1MCwiZ3JhY2VfZGF5cyI6'
               'NDUsImluc3RhbmNlX2lkIjoiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYiLCJpc3N1ZWRfYXQiOiIyMDI3LTAxLTAxVDAwOjAwOjAwWiIs'
               'ImtpZCI6Imh4bC10ZXN0Iiwia2luZCI6ImxlYXNlIiwibGVhc2VfZXhwaXJlcyI6IjIwMjctMDEtMDRUMDA6MDA6MDBaIiwibGljZW5zZV9leHBpcmVz'
               'IjoiMjAyNy0wMS0zMVQyMzo1OTo1OVoiLCJsaWNlbnNlX2lkIjoibGljXzAxMjM0NTY3ODlhYmNkZWYiLCJvdmVyX2xpbWl0X2dyYWNlX2RheXMiOjE0'
               'LCJwbGFuIjoicGFpZCIsInN0YXR1cyI6ImFjdGl2ZSIsInVwZGF0ZXMiOnRydWUsInYiOjF9.Xxr4ZcUjTyge7--EmimJ_K5QDkoQ0E4JziwJwE-i104'
               '3z2X4PSRq9PqbPZrj3FF5vX81i64pusbyY75ZMV_iAg')
        p = self.L.verify(tok)
        self.assertEqual((p['instance_id'], p['plan'], p['device_limit'], p['customer']), ('0123456789abcdef' * 2, 'paid', 100, 'Example Ltd'))
        self.assertEqual(self.L.iso(p['_lease_expires']), '2027-01-04T00:00:00Z')
        with self.assertRaises(self.L.Invalid):
            self.L.verify(tok[:-2] + ('AA' if tok[-2:] != 'AA' else 'BB'))

    def test_production_key_ships(self):
        sys.modules.pop('hxlicense', None)
        L = importlib.import_module('hxlicense')
        self.assertEqual(len(base64.b64decode(L.KEYS['hxl-1'], validate=True)), 32)
        self.assertNotIn('hxl-test', L.KEYS)   # the test key never ships

    def test_no_shipped_key_means_no_license(self):
        self.L.KEYS = {}
        with self.assertRaises(self.L.Invalid):
            self.L.verify(self.token())


class Evaluate(Base):
    def ev(self, lease, now, devices, state=None, iid=IID):
        return self.L.evaluate(lease, iid, now, devices, state)

    def test_new_install_is_free_tier(self):
        s = self.ev(None, NOW, 10)
        self.assertEqual((s['mode'], s['plan'], s['enroll_limit'], s['enroll_open'], s['room']), ('unlicensed', 'free', 50, True, None))
        self.assertEqual(s['banners'], [])

    def test_over_the_limit_has_14_days_then_enrollment_stops(self):
        s = self.ev(None, NOW, 51)
        self.assertTrue(s['over'] and s['enroll_open'])
        self.assertEqual(s['state']['over_since'], NOW)
        self.assertEqual(s['banners'][0]['level'], 'warning')
        s2 = self.ev(None, NOW + 13 * DAY, 55, s['state'])
        self.assertTrue(s2['enroll_open'])
        s3 = self.ev(None, NOW + 14 * DAY + 1, 55, s2['state'])
        self.assertFalse(s3['enroll_open'])
        self.assertEqual(s3['banners'][0]['level'], 'critical')
        back = self.ev(None, NOW + 15 * DAY, 50, s3['state'])
        self.assertTrue(back['enroll_open'])
        self.assertIsNone(back['state']['over_since'])

    def test_near_the_limit_shows_the_count(self):
        s = self.ev(self.lease(), NOW + 60, 185)
        self.assertEqual([b['level'] for b in s['banners']], ['info'])

    def test_paid_license_active(self):
        s = self.ev(self.lease(), NOW + 60, 150)
        self.assertEqual((s['mode'], s['plan'], s['device_limit'], s['enroll_open'], s['updates']), ('active', 'paid', 200, True, True))

    def test_trial_days_left(self):
        t = self.lease(plan='trial', device_limit=100, license_expires=iso(NOW + 20 * DAY))
        s = self.ev(t, NOW + 60, 30)
        self.assertEqual(s['banners'], [{'level': 'info', 'text': s['banners'][0]['text']}])
        self.assertIn('20 days left', s['banners'][0]['text'])
        late = self.lease(plan='trial', device_limit=100, license_expires=iso(NOW + 2 * DAY + 60), issued_at=iso(NOW))
        self.assertEqual(self.ev(late, NOW + 60, 30)['banners'][0]['level'], 'warning')

    def test_lapsed_lease_stops_enrollment_above_free_tier(self):
        lease = self.lease()
        s = self.ev(lease, NOW + 4 * DAY, 120)
        self.assertEqual(s['mode'], 'grace')
        self.assertEqual(s['lapse_at'], NOW + 3 * DAY)
        self.assertFalse(s['enroll_open'])
        self.assertFalse(s['updates'])
        self.assertEqual(s['banners'][0]['level'], 'critical')
        low = self.ev(lease, NOW + 4 * DAY, 40)
        self.assertTrue(low['enroll_open'])
        self.assertEqual(low['room'], 10)   # only up to the free tier
        later = self.ev(lease, NOW + 3 * DAY + 45 * DAY + 1, 120)
        self.assertEqual((later['mode'], later['plan'], later['device_limit'], later['enroll_open']), ('lapsed', 'free', 50, False))

    def test_license_end_lapses_before_the_lease(self):
        lease = self.lease(license_expires=iso(NOW + DAY), status='canceled')
        self.assertEqual(self.ev(lease, NOW + DAY + 1, 10)['mode'], 'grace')

    def test_revoked_lapses_at_once(self):
        s = self.ev(self.lease(status='revoked'), NOW + 60, 10)
        self.assertEqual(s['mode'], 'grace')

    def test_free_lease_that_cannot_be_renewed_keeps_the_free_rules(self):
        free = self.lease(plan='free', device_limit=50, license_expires=None)
        s = self.ev(free, NOW + 5 * DAY, 51)
        self.assertEqual(s['mode'], 'grace')
        self.assertTrue(s['enroll_open'])   # the usual 14 days over the limit
        self.assertIn('license server', ' '.join(b['text'] for b in s['banners']))

    def test_lease_for_another_server_is_ignored(self):
        s = self.ev(self.lease(instance_id=OTHER), NOW + 60, 10)
        self.assertEqual(s['mode'], 'unlicensed')

    def test_turning_the_clock_back_does_not_extend_anything(self):
        lease = self.lease()
        s = self.ev(lease, NOW + 4 * DAY, 10)
        self.assertEqual(s['mode'], 'grace')
        back = self.ev(lease, NOW + 60, 10, s['state'])   # clock set back into the lease
        self.assertEqual((back['mode'], back['clock']), ('grace', 'back'))
        self.assertIn('clock is wrong', ' '.join(b['text'] for b in back['banners']))

    def test_clock_far_behind_uses_the_lease_time(self):
        s = self.ev(self.lease(), NOW - 10 * DAY, 10)
        self.assertEqual((s['clock'], s['now'], s['mode']), ('behind', NOW, 'active'))

    def test_failed_checkins_warn_before_the_lease_ends(self):
        s = self.ev(self.lease(), NOW + 2 * DAY + 3600, 10)
        self.assertIn('could not reach the license server', ' '.join(b['text'] for b in s['banners']))

    def test_offline_file_warns_30_days_before_it_ends(self):
        off = self.lease(kind='offline', lease_expires=iso(NOW + 365 * DAY), license_expires=iso(NOW + 365 * DAY))
        self.assertEqual(self.ev(off, NOW + 60, 10)['banners'], [])
        self.assertIn('offline license file', self.ev(off, NOW + 340 * DAY, 10)['banners'][0]['text'])

    def test_cannot_count_never_blocks(self):
        s = self.ev(self.lease(), NOW + 4 * DAY, None)
        self.assertTrue(s['enroll_open'])


class Devices(Base):
    def test_count(self):
        self.fleet(5, old=3, waiting=2)
        n, by = self.L.count_devices(NOW)
        self.assertEqual(n, 7)
        self.assertEqual(by, {'windows': 5, 'macos': 2})

    def test_fallback_registry(self):
        self.fleet(4, old=1)
        self.L.FLEET.write_text('not json')
        self.assertEqual(self.L.count_devices(NOW), (5, {}))
        self.L.REGISTRY.unlink()
        self.assertEqual(self.L.count_devices(NOW), (None, {}))


class Gate(Base):
    def setUp(self):
        super().setUp()
        sys.modules.pop('protocol', None)
        self.P = importlib.import_module('protocol')
        self.P.LICENSE_GATE = self.L.GATE

    def write(self, s, reg):
        g = self.L.gate(s, NOW, reg)
        self.assertTrue(self.L.write_gate(g))
        return g

    def test_missing_or_broken_file_never_blocks(self):
        self.P.license_gate(10 ** 6)
        self.L.GATE.write_text('{')
        self.P.license_gate(10 ** 6)

    def test_closed_gate_refuses_new_agents(self):
        s = self.L.evaluate(self.lease(), IID, NOW + 4 * DAY, 120)
        g = self.write(s, 130)
        self.assertFalse(g['enroll_open'])
        with self.assertRaisesRegex(ValueError, 'license has ended'):
            self.P.license_gate(130)

    def test_room_caps_the_registry(self):
        s = self.L.evaluate(self.lease(), IID, NOW + 4 * DAY, 45)   # lapsed: 5 more up to the free tier
        g = self.write(s, 48)                                     # 3 registered agents are stale
        self.assertEqual(g['max_registered'], 53)
        self.P.license_gate(52)
        with self.assertRaises(ValueError):
            self.P.license_gate(53)

    def test_open_gate_has_no_cap_while_licensed(self):
        g = self.write(self.L.evaluate(self.lease(), IID, NOW + 60, 150), 160)
        self.assertEqual((g['enroll_open'], g['max_registered']), (True, None))
        self.P.license_gate(10 ** 6)

    def test_receiver_calls_the_gate_only_for_new_agents(self):
        src = (helpers.ROOT / 'src/ops/sentinel/protocol.py').read_text()
        enroll = src[src.index('def enroll('):src.index('def num(')]
        self.assertLess(enroll.index('if host in agents'), enroll.index('license_gate('))


class FakeServer:
    """Stands in for license.hxrmm.app: records the calls and answers like API version 1."""

    def __init__(self, test):
        self.t, self.calls, self.answers = test, [], {}

    def __call__(self, path, body, base=None):
        self.calls.append((path, body))
        if path in self.answers:
            return self.answers[path]
        now = int(time.time())
        if path == 'register':
            return 200, {'license_key': KEY, 'license_id': 'lic_00000000000000aa',
                         'lease': self.t.token(plan='free', device_limit=50, license_expires=None, issued_at=iso(now), lease_expires=iso(now + 3 * DAY), instance_id=body['instance_id'])}
        if path in ('lease', 'activate', 'trial'):
            plan = 'trial' if path == 'trial' else 'paid'
            return 200, {'license_id': 'lic_0123456789abcdef', **({'license_key': KEY} if path == 'trial' else {}),
                         'lease': self.t.token(plan=plan, device_limit=100 if plan == 'trial' else 200, issued_at=iso(now), lease_expires=iso(now + 3 * DAY), license_expires=iso(now + 30 * DAY), instance_id=body['instance_id'])}
        return 200, {'ok': True}


class Flow(Base):
    def setUp(self):
        super().setUp()
        self.fleet(12, now=time.time())
        self.server = FakeServer(self)
        self.patch = mock.patch.object(self.L, 'post', self.server)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        super().tearDown()

    def test_new_install_starts_its_trial(self):
        self.L.checkin()
        path, body = self.server.calls[-1]
        self.assertEqual(path, 'trial')
        self.assertEqual(set(body), {'instance_id', 'version', 'devices'})
        self.assertEqual(self.L.status()['plan'], 'trial')

    def test_trial_unreachable_is_tried_again(self):
        def down(*a, **k):
            raise self.L.Unreachable('Could not reach the license server (timed out)')
        with mock.patch.object(self.L, 'post', down):
            with self.assertRaises(self.L.Invalid):
                self.L.checkin()
        self.L.checkin(True)
        self.assertEqual([p for p, _ in self.server.calls], ['trial'])

    def test_new_install_registers_when_the_trial_was_used_then_renews(self):
        self.server.answers['trial'] = (409, {'error': 'trial_used', 'message': 'x'})
        self.assertTrue(self.L.due())
        self.L.checkin()
        self.assertEqual([p for p, _ in self.server.calls], ['trial', 'register'])
        path, body = self.server.calls[-1]
        self.assertEqual(path, 'register')
        self.assertEqual(set(body), {'instance_id', 'version', 'devices'})   # nothing else leaves the server
        self.assertEqual((body['version'], body['devices']), ('2.0.0-Build016', 12))
        lic = json.loads((self.dir / 'etc' / 'license.json').read_text())
        self.assertEqual(lic['license_key'], KEY)
        self.assertEqual(oct((self.dir / 'etc' / 'license.json').stat().st_mode & 0o777), '0o600')
        self.assertFalse(self.L.due())
        self.L.checkin(True)
        path, body = self.server.calls[-1]
        self.assertEqual(path, 'lease')
        self.assertEqual((body['license_key'], body['telemetry_opt_in'], body['telemetry']), (KEY, False, None))

    def test_improvement_program_adds_telemetry_only_when_on(self):
        self.L.activate(KEY)
        self.L.set_program(True)
        self.L.checkin(True)
        body = self.server.calls[-1][1]
        self.assertTrue(body['telemetry_opt_in'])
        t = body['telemetry']
        self.assertEqual(t['devices_by_os'], {'windows': 12})
        self.assertNotIn('host', json.dumps(t).lower())
        self.L.set_program(False)
        self.L.checkin(True)
        self.assertIsNone(self.server.calls[-1][1]['telemetry'])

    def test_activate_and_refusals(self):
        with self.assertRaisesRegex(self.L.Invalid, 'looks like'):
            self.L.activate('not a key')
        self.server.answers['activate'] = (409, {'error': 'bound_elsewhere', 'message': 'x'})
        with self.assertRaisesRegex(self.L.Invalid, 'another HX RMM server'):
            self.L.activate(KEY.lower())
        st = json.loads((self.dir / 'etc' / 'state.json').read_text())
        self.assertEqual(st['last_code'], 'bound_elsewhere')
        del self.server.answers['activate']
        self.L.activate(KEY)
        s = self.L.status()
        self.assertEqual((s['plan'], s['mode'], s['license_key']), ('paid', 'active', 'HX-•••••-•••••-•••••-•••••-STVWX'))
        self.assertNotIn(KEY, json.dumps(s))

    def test_a_lease_for_another_instance_is_refused(self):
        self.server.answers['trial'] = (200, {'lease': self.token(instance_id=OTHER, issued_at=iso(time.time()), lease_expires=iso(time.time() + DAY))})
        with self.assertRaisesRegex(self.L.Invalid, 'another server'):
            self.L.checkin()

    def test_unreachable_keeps_the_lease(self):
        self.L.activate(KEY)

        def down(*a, **k):
            raise self.L.Unreachable('Could not reach the license server (timed out)')
        with mock.patch.object(self.L, 'post', down):
            with self.assertRaises(self.L.Invalid):
                self.L.checkin(True)
        s = self.L.status()
        self.assertEqual((s['plan'], s['mode']), ('paid', 'active'))
        self.assertIn('timed out', s['checkin']['error'])

    def test_trial_by_hand(self):
        with self.assertRaises(self.L.Invalid):
            self.L.trial('not-an-email')
        self.L.trial()
        self.assertNotIn('email', self.server.calls[-1][1])
        self.L.trial('admin@example.com')
        self.assertEqual(self.server.calls[-1][1]['email'], 'admin@example.com')
        self.assertEqual(self.L.status()['plan'], 'trial')

    def test_offline_file(self):
        iid = self.L.instance()['instance_id']
        now = time.time()
        with self.assertRaisesRegex(self.L.Invalid, 'another server'):
            self.L.import_offline(self.token(kind='offline', instance_id=OTHER, issued_at=iso(now), lease_expires=iso(now + 300 * DAY)))
        self.L.import_offline(self.token(kind='offline', instance_id=iid, issued_at=iso(now), lease_expires=iso(now + 300 * DAY)) + '\n')
        s = self.L.status()
        self.assertEqual((s['lease']['kind'], s['mode']), ('offline', 'active'))
        self.assertFalse(self.L.due())   # no automatic check-ins on a server without internet

    def test_instance_licensed_is_explained(self):
        self.server.answers['trial'] = (409, {'error': 'instance_licensed', 'message': 'x'})
        self.server.answers['register'] = (409, {'error': 'instance_licensed', 'message': 'x'})
        with self.assertRaisesRegex(self.L.Invalid, 'Enter its key'):
            self.L.checkin()

    def test_deactivate_falls_back_to_free(self):
        self.L.activate(KEY)
        self.L.deactivate()
        paths = [p for p, _ in self.server.calls]
        self.assertEqual(paths[-2:], ['deactivate', 'register'])
        self.assertEqual(self.L.status()['plan'], 'free')

    def test_feedback(self):
        with self.assertRaises(self.L.Invalid):
            self.L.feedback('rant', 'hello there')
        with self.assertRaises(self.L.Invalid):
            self.L.feedback('idea', 'x')
        self.L.feedback('idea', 'Please add a dark mode for reports', 'admin@example.com')
        path, body = self.server.calls[-1]
        self.assertEqual((path, body['category'], body['contact_email']), ('feedback', 'idea', 'admin@example.com'))

    def test_tick_writes_the_gate(self):
        s = self.L.tick()
        self.assertEqual(s['plan'], 'trial')
        g = json.loads(self.L.GATE.read_text())
        self.assertEqual((g['schema'], g['enroll_open'], g['max_registered']), (1, True, None))
        self.assertEqual(oct(self.L.GATE.stat().st_mode & 0o777), '0o644')

    def test_feed_headers_carry_the_lease_not_the_key(self):
        self.L.activate(KEY)
        h = self.L.feed_headers()
        self.assertTrue(h['Authorization'].startswith('Bearer hxl1.'))
        self.assertEqual(h['X-HX-Instance'], self.L.instance()['instance_id'])
        self.assertNotIn(KEY, json.dumps(h))

    def test_api_permissions_and_audit(self):
        code, d = self.L.api(False, {}, False, False)
        self.assertEqual((code, d['can_admin'], d['can_edit']), (200, False, False))
        with self.assertRaisesRegex(self.L.Invalid, 'administrator'):
            self.L.api(True, {'action': 'activate', 'key': KEY}, False, True)
        code, d = self.L.api(True, {'action': 'program', 'on': True}, False, True)
        self.assertTrue(d['improvement_program'])
        code, d = self.L.api(True, {'action': 'activate', 'key': KEY}, True, True)
        self.assertEqual(d['plan'], 'paid')
        self.assertEqual(self.L.audit_body({'action': 'activate', 'key': KEY}), {'action': 'activate', 'key': 'HX-•••••-•••••-•••••-•••••-STVWX'})
        self.assertEqual(self.L.audit_body({'action': 'offline', 'file': 'hxl1.x.y'}), {'action': 'offline'})
        self.assertEqual(self.L.audit_body({'action': 'feedback', 'category': 'idea', 'message': 'secret'}), {'action': 'feedback', 'category': 'idea'})


class Wiring(unittest.TestCase):
    def test_roles(self):
        import hxrbac
        self.assertEqual(hxrbac.classify('update-center', '/updates/api/license', {'action': 'activate'})[0], 'admin')
        self.assertEqual(hxrbac.classify('update-center', '/updates/api/license', {'action': 'program'})[0], 'settings')

    def test_installed(self):
        import provision
        self.assertEqual(provision.MODULES['src/licensing'], 'licensing')
        self.assertIn('hxrmm-license.timer', provision.SERVICES)
        self.assertEqual(provision.DIRS[pathlib.Path('/etc/hxrmm/license')], ('root', 'root', 0o700))

    def test_console_page(self):
        html = (helpers.ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('<a href="#license" data-tab="license">', html)
        self.assertIn('<section id="license" class="page" hidden>', html)
        self.assertIn('/license.js?v=', html)
        ops = (helpers.ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("FILES['/license.js']", ops)
        js = (helpers.ROOT / 'src/ops/web/license.js').read_text()
        self.assertNotIn('innerHTML', js)

    def test_update_center_route(self):
        src = (helpers.ROOT / 'src/update-center/update_center.py').read_text()
        self.assertIn("path == '/updates/api/license'", src)
        self.assertIn('hxlicense.audit_body', src)


if __name__ == '__main__':
    unittest.main()
