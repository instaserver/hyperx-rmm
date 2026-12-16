"""Browser push (hxwebpush): RFC 8291 encryption, RFC 8292 VAPID, subscriptions, who gets what, and the hxnotify channel."""
import base64, hashlib, hmac, io, json, pathlib, struct, tempfile, time, unittest, urllib.error, urllib.parse
import helpers

helpers.load_settings({'ops_url': 'https://ops.example.com', 'admin_networks': ['192.0.2.0/24']})
import hxwebpush as W
import hxnotify as N
try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # the server installs python3-cryptography; CI installs it with pip
    ec = None


def b64(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def unb64(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


class Browser:
    """The receiving side of RFC 8291, written from the RFC independently of hxwebpush."""

    def __init__(self, endpoint='https://fcm.googleapis.com/fcm/send/abc123def456'):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub = self.key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.auth = b'\x01' * 16
        self.endpoint = endpoint

    def sub(self):
        return {'endpoint': self.endpoint, 'keys': {'p256dh': b64(self.pub), 'auth': b64(self.auth)}}

    def decrypt(self, body):
        salt, rs, idlen = body[:16], struct.unpack('>I', body[16:20])[0], body[20]
        as_pub = body[21:21 + idlen]; ct = body[21 + idlen:]
        assert rs == 4096 and idlen == 65
        secret = self.key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_pub))
        h = lambda k, d: hmac.new(k, d, hashlib.sha256).digest()
        ikm = h(h(self.auth, secret), b'WebPush: info\x00' + self.pub + as_pub + b'\x01')
        prk = h(salt, ikm)
        pt = AESGCM(h(prk, b'Content-Encoding: aes128gcm\x00\x01')[:16]).decrypt(h(prk, b'Content-Encoding: nonce\x00\x01')[:12], ct, None)
        assert pt.endswith(b'\x02')
        return pt[:-1]


class Resp:
    def __init__(self, status): self.status = status
    def __enter__(self): return self
    def __exit__(self, *a): return False


class Opener:
    """Records requests; answers with the status set per endpoint (default 201)."""

    def __init__(self, status=None):
        self.requests = []; self.status = status or {}

    def open(self, req, timeout=None):
        self.requests.append(req); s = self.status.get(req.full_url, 201)
        if s >= 400: raise urllib.error.HTTPError(req.full_url, s, 'x', {}, io.BytesIO())
        return Resp(s)


@unittest.skipUnless(ec, 'cryptography not installed')
class Base(unittest.TestCase):
    def setUp(self):
        d = pathlib.Path(tempfile.mkdtemp())
        self.store, self.keys, self.users = d / 'webpush.json', d / 'vapid.json', d / 'users.json'
        self.users.write_text(json.dumps({'alice': {'enabled': True, 'role': 'admin'}, 'vic': {'enabled': True, 'role': 'viewer'},
                                          'gone': {'enabled': False, 'role': 'admin'}}))
        self.kw = dict(path=self.store, users_path=self.users, keys_path=self.keys)
        W.public_key(self.keys)


class Encryption(Base):
    def test_round_trip(self):
        b = Browser(); msg = b'{"title":"hello"}'
        self.assertEqual(b.decrypt(W.encrypt(msg, b.pub, b.auth)), msg)

    def test_every_message_is_different(self):
        b = Browser()
        self.assertNotEqual(W.encrypt(b'x', b.pub, b.auth), W.encrypt(b'x', b.pub, b.auth))

    def test_too_long(self):
        b = Browser()
        with self.assertRaises(W.Invalid): W.encrypt(b'x' * 4000, b.pub, b.auth)

    def test_vapid_jwt_verifies(self):
        k = W.load_keys(self.keys); now = time.time()
        jwt = W.vapid_jwt(k['key'], 'https://fcm.googleapis.com/fcm/send/x', 'https://ops.example.com', now)
        head, claims, sig = jwt.split('.')
        self.assertEqual(json.loads(unb64(head)), {'typ': 'JWT', 'alg': 'ES256'})
        c = json.loads(unb64(claims))
        self.assertEqual(c['aud'], 'https://fcm.googleapis.com'); self.assertEqual(c['sub'], 'https://ops.example.com')
        self.assertLessEqual(c['exp'], now + 24 * 3600)
        raw = unb64(sig); self.assertEqual(len(raw), 64)
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64(k['public']))
        pub.verify(encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big')),
                   (head + '.' + claims).encode(), ec.ECDSA(hashes.SHA256()))

    def test_key_file_is_private_and_kept(self):
        self.assertEqual(self.keys.stat().st_mode & 0o777, 0o600)
        self.assertEqual(W.public_key(self.keys), W.public_key(self.keys))


class Subscriptions(Base):
    def test_only_browser_push_services(self):
        with self.assertRaises(W.Invalid): W.check_endpoint('https://' + 'user:pw' + '@' + 'fcm.googleapis.com/fcm/send/abcd')  # credentials in the address
        for bad in ('https://evil.example.com/push/abcdefghijk', 'http://fcm.googleapis.com/fcm/send/abcdef',
                    'https://fcm.googleapis.com:8443/fcm/send/abc',
                    'https://fcm.googleapis.com.example.com/fcm/send/x', 'https://192.0.2.10/fcm/send/abcdefgh'):
            with self.assertRaises(W.Invalid, msg=bad): W.check_endpoint(bad)
        for good in ('https://fcm.googleapis.com/fcm/send/abc', 'https://updates.push.services.mozilla.com/wpush/v2/abc',
                     'https://web.push.apple.com/QAbc123', 'https://wns2-par02p.notify.windows.com/w/?token=abc'):
            W.check_endpoint(good)

    def test_bad_keys_refused(self):
        s = Browser().sub(); s['keys']['p256dh'] = b64(b'\x04' + b'\x00' * 64)
        with self.assertRaises(W.Invalid): W.subscribe('alice', s, path=self.store)
        s = Browser().sub(); s['keys']['auth'] = b64(b'1234')
        with self.assertRaises(W.Invalid): W.subscribe('alice', s, path=self.store)

    def test_subscribe_unsubscribe(self):
        b = Browser(); i = W.subscribe('alice', b.sub(), 'Safari on iPhone', path=self.store)
        self.assertEqual(self.store.stat().st_mode & 0o777, 0o600)
        self.assertEqual(W.devices(self.store)[i]['user'], 'alice')
        with self.assertRaises(W.Invalid): W.unsubscribe('vic', endpoint=b.endpoint, path=self.store)
        self.assertTrue(W.unsubscribe('vic', device=i, admin=True, path=self.store))
        self.assertEqual(W.devices(self.store), {})

    def test_per_user_limit_drops_oldest(self):
        ids = [W.subscribe('alice', Browser(f'https://fcm.googleapis.com/fcm/send/dev{n:04d}').sub(), path=self.store, now=1000 + n)
               for n in range(W.MAX_PER_USER + 2)]
        left = W.devices(self.store)
        self.assertEqual(len(left), W.MAX_PER_USER); self.assertNotIn(ids[0], left); self.assertIn(ids[-1], left)

    def test_label(self):
        self.assertEqual(W.label_of('Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Version/17.4 Mobile/15E148 Safari/604.1'), 'Safari on iPhone')
        self.assertEqual(W.label_of('Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36'), 'Chrome on Android')


class Sending(Base):
    def setUp(self):
        super().setUp()
        self.a, self.v, self.g = Browser('https://fcm.googleapis.com/fcm/send/alice1'), Browser('https://web.push.apple.com/vic1'), Browser('https://fcm.googleapis.com/fcm/send/gone1')
        W.subscribe('alice', self.a.sub(), path=self.store); W.subscribe('vic', self.v.sub(), path=self.store); W.subscribe('gone', self.g.sub(), path=self.store)

    def test_alert_reaches_enabled_accounts_encrypted(self):
        o = Opener(); sent, failed, _ = W.send('alert', 'Disk full', 'FS01 C: 98%', 'critical', opener=o, **self.kw)
        self.assertEqual((sent, failed), (2, 0))
        urls = {r.full_url for r in o.requests}
        self.assertEqual(urls, {self.a.endpoint, self.v.endpoint})  # the disabled account gets nothing
        for r in o.requests:
            h = {k.lower(): v for k, v in r.header_items()}
            self.assertEqual(h['content-encoding'], 'aes128gcm'); self.assertEqual(h['urgency'], 'high')
            self.assertTrue(h['authorization'].startswith('vapid t=') and ', k=' in h['authorization'])
            b = self.a if r.full_url == self.a.endpoint else self.v
            msg = json.loads(b.decrypt(r.data))
            self.assertEqual((msg['title'], msg['body'], msg['kind']), ('Disk full', 'FS01 C: 98%', 'alert'))
            self.assertNotIn(b'FS01', r.data)

    def test_approvals_only_to_administrators(self):
        o = Opener(); out = W.notify_approval('2 updates waiting for approval', 'FS01: KB5000001', opener=o, **self.kw)
        self.assertEqual([r.full_url for r in o.requests], [self.a.endpoint])
        self.assertIn('sent to 1 device', out)
        self.assertEqual(json.loads(self.a.decrypt(o.requests[0].data))['url'], '/#approvals')

    def test_gone_devices_removed(self):
        o = Opener({self.v.endpoint: 410}); sent, failed, why = W.send('alert', 't', 'b', opener=o, **self.kw)
        self.assertEqual((sent, failed), (1, 1)); self.assertIn('410', why)
        self.assertNotIn(W.device_id(self.v.endpoint), W.devices(self.store))
        o = Opener({self.a.endpoint: 500}); W.send('alert', 't', 'b', opener=o, **self.kw)
        self.assertIn('500', W.devices(self.store)[W.device_id(self.a.endpoint)]['last_error'])

    def test_one_account(self):
        o = Opener(); W.send('test', 't', 'b', who='vic', opener=o, **self.kw)
        self.assertEqual([r.full_url for r in o.requests], [self.v.endpoint])

    def test_nothing_to_send(self):
        W.clear(self.store)
        with self.assertRaises(W.Invalid): W.send('alert', 't', 'b', opener=Opener(), **self.kw)
        self.assertIn('not sent', W.notify_approval('t', 'b', opener=Opener(), **self.kw))

    def test_long_body_clipped(self):
        raw = W.payload('alert', 'x' * 500, 'é' * 10000)
        self.assertLessEqual(len(raw), W.MAX_PAYLOAD); self.assertEqual(len(json.loads(raw)['title']), 120)

    def test_payload_url_stays_on_site(self):
        for bad in ('https://evil.example.com/', '//evil.example.com', 'javascript:alert(1)'):
            self.assertEqual(json.loads(W.payload('alert', 't', 'b', url=bad))['url'], '/')


class Channel(Base):
    def test_webpush_is_a_channel(self):
        self.assertIn('webpush', N.CHANNELS)
        cfg = N.merge({}, {'webpush': {'enabled': True, 'min_severity': 'critical'}})
        self.assertEqual(cfg['webpush']['min_severity'], 'critical')
        self.assertIn('webpush', N.public(cfg)['channels'])

    def test_channel_sends_through_hxwebpush(self):
        b = Browser(); W.subscribe('alice', b.sub(), path=self.store)
        old = (W.STORE, W.USERS, W.KEYS); W.STORE, W.USERS, W.KEYS = self.store, self.users, self.keys
        try:
            o = Opener(); ok, why = N.deliver('webpush', {'enabled': True}, N._message('Sentinel', 'FS01 down', 'critical'), o)
            self.assertTrue(ok, why); self.assertEqual(json.loads(b.decrypt(o.requests[0].data))['body'], 'FS01 down')
            W.clear(self.store)
            ok, why = N.deliver('webpush', {'enabled': True}, N._message('Sentinel', 'x', 'info'), Opener())
            self.assertFalse(ok); self.assertIn('No device', why)
        finally:
            W.STORE, W.USERS, W.KEYS = old


if __name__ == '__main__':
    unittest.main()
