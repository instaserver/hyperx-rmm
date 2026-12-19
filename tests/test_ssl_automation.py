"""HX SSL AUTOMATION 1.0.0: Certificate Management.

The certificate store (hxcerts: internal CA, import and export, CSRs, revocation and CRL, inventory, alerts), the ACME
client against a stand-in ACME server that checks every JWS signature (hxacme), DNS providers against a stand-in
Cloudflare API and a TXT lookup against a local DNS answer (hxdns), SSL scans of a local TLS server (hxsslscan), the
permissions, the broker routes end to end (issuing with DNS-01 and HTTP-01, installing, discovering: the Linux device
program really runs, as in test_device_tools), and the navigation.
"""
import asyncio, base64, hashlib, json, os, pathlib, re, secrets, shutil, socket, ssl, struct, subprocess, sys, tempfile, threading, time, unittest, urllib.parse
from unittest import mock
import helpers
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
import hxrbac, hxapprovals, hxvault, hxcerts, hxacme, hxdns, hxsslscan  # noqa: E402

try:
    import aiohttp  # noqa: F401
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    import certificates as CM
except ImportError:
    aiohttp = None
try:
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives import hashes
except ImportError:
    ec = None

API = '/updates/remote/certs/api/'
OPENSSL = '/usr/bin/openssl'


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxvault, 'KEY', self.dir / 'vault.key'), mock.patch.object(hxcerts, 'DB', self.dir / 'certs.sqlite3'),
                        mock.patch.object(hxcerts, 'alert_days', lambda: (30, 7))]
        for p in self.patches:
            p.start()
        hxvault.KEY.write_text(secrets.token_hex(32) + '\n')

    def tearDown(self):
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def selfsigned(self, names=('www.example.com',), days=90, kind='ec'):
        d = pathlib.Path(tempfile.mkdtemp(dir=self.dir))
        args = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256'] if kind == 'ec' else ['-newkey', 'rsa:2048']
        subprocess.run([OPENSSL, 'req', '-x509', *args, '-nodes', '-keyout', str(d / 'k.pem'), '-out', str(d / 'c.pem'), '-subj', '/CN=' + names[0],
                        '-addext', 'subjectAltName=' + ','.join('DNS:' + n for n in names), '-days', str(days)], check=True, capture_output=True)
        return (d / 'c.pem').read_text(), (d / 'k.pem').read_text()


class Store(Base):
    def test_internal_ca_issue_export_revoke(self):
        ca = hxcerts.ca_create({'name': 'Example Internal CA', 'organization': 'Example'}, 'ann')
        self.assertEqual(ca['key'], 'ECDSA P-384')
        with self.assertRaisesRegex(hxcerts.Error, 'exists already'):
            hxcerts.ca_create({}, 'ann')
        cid = hxcerts.create({'source': 'ca', 'name': 'Intranet', 'domains': 'intranet.example.com fs01 192.0.2.5', 'validity_days': 90, 'renew_days': 20}, 'ann')
        self.assertEqual(hxcerts.due_renewals(), [cid])   # never issued: due
        hxcerts.ca_issue(cid, 'ann')
        d = hxcerts.detail(cid)
        self.assertEqual((d['state'], d['domains'], d['key_desc']), ('issued', ['intranet.example.com', 'fs01', '192.0.2.5'], 'ECDSA P-256'))
        self.assertIn('CN=Example Internal CA', d['issuer'])
        self.assertEqual(hxcerts.due_renewals(), [])
        self.assertEqual(hxcerts.due_renewals(time.time() + 75 * 86400), [cid])
        info = hxcerts.parse(d['pem'])
        self.assertEqual(info['names'], ['intranet.example.com', 'fs01', '192.0.2.5'])
        # the key is sealed: not in the database file in clear
        key = hxcerts.private_key(cid)
        self.assertNotIn(key.split('\n')[1].encode(), hxcerts.DB.read_bytes())
        self.assertTrue(hxcerts.key_matches(d['pem'], key))
        # exports: public without the key; the key only with include_key
        self.assertTrue(hxcerts.export(cid, 'fullchain')[1].count(b'BEGIN CERTIFICATE') == 2)
        with self.assertRaisesRegex(hxcerts.Error, 'Export private keys'):
            hxcerts.export(cid, 'pfx', 'longpassword')
        for fmt in ('pfx', 'pfx-legacy'):
            name, pfx, ctype = hxcerts.export(cid, fmt, 'longpassword', True)
            certs, k2 = hxcerts.from_pkcs12(pfx, 'longpassword')
            self.assertTrue(hxcerts.key_matches(certs[0], k2))
        with self.assertRaisesRegex(hxcerts.Error, 'wrong password'):
            hxcerts.from_pkcs12(pfx, 'nope')
        # a renewal makes a new key and keeps the old certificate as a version
        hxcerts.ca_issue(cid, 'ann')
        self.assertNotEqual(hxcerts.private_key(cid), key)
        self.assertEqual(len(hxcerts.detail(cid)['versions']), 2)
        self.assertIn('renewed', [h['event'] for h in hxcerts.detail(cid)['history']])
        hxcerts.revoked(cid, 'superseded', 'ann')
        crl = hxcerts.crl()
        text = subprocess.run([OPENSSL, 'crl', '-noout', '-text'], input=crl.encode(), capture_output=True, check=True).stdout.decode()
        self.assertIn(hxcerts.get(cid)['serial'].upper(), text.replace(':', '').upper())
        self.assertFalse(hxcerts.get(cid)['auto_renew'])
        self.assertEqual(hxcerts.check(), 0)
        with self.assertRaisesRegex(hxcerts.Error, 'issued first'):
            hxcerts.ca_delete('ann')

    def test_import_pem_and_pfx_and_csr(self):
        cert, key = self.selfsigned(('shop.example.com', 'example.com'))
        cid = hxcerts.import_cert({'cert': cert, 'key': key}, 'ann')
        d = hxcerts.detail(cid)
        self.assertEqual((d['name'], d['source'], d['domains'], d['auto_renew']), ('shop.example.com', 'import', ['shop.example.com', 'example.com'], False))
        other_cert, other_key = self.selfsigned()
        with self.assertRaisesRegex(hxcerts.Error, 'does not belong'):
            hxcerts.import_cert({'name': 'X', 'cert': cert, 'key': other_key}, 'ann')
        with self.assertRaisesRegex(hxcerts.Error, 'without a password'):
            hxcerts.import_cert({'name': 'X', 'cert': cert, 'key': '-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----'}, 'ann')
        pfx = hxcerts.pkcs12(cert, '', key, 'secret-pass')
        cid2 = hxcerts.import_cert({'name': 'From PFX', 'pfx': base64.b64encode(pfx).decode(), 'password': 'secret-pass'}, 'ann')
        self.assertEqual(hxcerts.get(cid2)['sha256'], hxcerts.get(cid)['sha256'])
        # a CSR for a commercial CA: the answer must hold the CSR's key
        c3 = hxcerts.create({'source': 'csr', 'name': 'Commercial', 'domains': ['shop.example.com']}, 'ann')
        k3 = hxcerts.new_key('rsa2048')
        hxcerts.set_pending(c3, k3, None, hxcerts.csr_pem(hxcerts.csr(k3, ['shop.example.com'])), 'waiting_csr')
        with self.assertRaisesRegex(hxcerts.Error, 'not for the CSR'):
            hxcerts.complete_csr(c3, cert, 'ann')
        with hxcerts.workdir() as w:
            (w / 'k').write_text(k3)
            signed = subprocess.run([OPENSSL, 'req', '-x509', '-new', '-key', str(w / 'k'), '-subj', '/CN=shop.example.com', '-days', '30'],
                                    capture_output=True, check=True).stdout.decode()
        out = hxcerts.complete_csr(c3, signed, 'ann')
        self.assertEqual((out['state'], out['csr']), ('issued', ''))

    def test_names_and_targets_are_checked(self):
        for bad in ('*.*.example.com', 'exa mple.com', 'localhost', '192.0.2.1'):
            with self.assertRaises(hxcerts.Error, msg=bad):
                hxcerts.domains_of([bad])
        self.assertEqual(hxcerts.domains_of('WWW.Example.com, *.example.com www.example.com'), ['www.example.com', '*.example.com'])
        self.assertEqual(hxcerts.domains_of(['fs01', '192.0.2.1'], public=False), ['fs01', '192.0.2.1'])
        hxcerts.ca_create({}, 'ann')
        cid = hxcerts.create({'source': 'ca', 'name': 'Web', 'domains': 'web.example.com'}, 'ann')
        t = hxcerts.target(hxcerts.add_target(cid, 'fs01', 'nginx', {}, 'ann'))
        self.assertEqual((t['host'], t['options']['cert_path']), ('FS01', '/etc/ssl/hyperx/web/fullchain.pem'))
        for kind, opts, why in (('nginx', {'cert_path': '/etc/../root/x'}, r'\.\.'), ('file', {}, 'at least one'), ('file', {'key_path': '/proc/x'}, 'full path'),
                                ('iis', {'site': 'Default Web Site', 'sni': True}, 'SNI needs'), ('file', {'cert_path': '/srv/a', 'reload': '-x'}, 'service'),
                                ('winfile', {'pfx_path': '/srv/a.pfx'}, 'full path'), ('nope', {}, 'Choose')):
            with self.assertRaisesRegex(hxcerts.Error, why, msg=kind):
                hxcerts.add_target(cid, 'FS01', kind, opts, 'ann')
        with self.assertRaisesRegex(hxcerts.Error, 'already in the list'):
            hxcerts.add_target(cid, 'FS01', 'nginx', {}, 'ann')
        with self.assertRaisesRegex(hxcerts.Error, 'HTTP|Wildcard'):
            hxcerts.create({'source': 'acme', 'name': 'W', 'domains': '*.example.com', 'account': 1, 'challenge': {'type': 'http-01', 'host': 'FS01', 'webroot': '/var/www'}}, 'ann')

    def test_inventory_and_alerts(self):
        old, _ = self.selfsigned(('old.example.com',), days=3)
        new, _ = self.selfsigned(('new.example.com',), days=200, kind='rsa')
        found = [{'location': 'nginx /etc/ssl/old.pem', 'kind': 'nginx', 'pem': old, 'paths': {'cert_path': '/etc/ssl/old.pem'}},
                 {'location': 'apache /etc/ssl/new.pem', 'kind': 'apache', 'pem': new}, {'location': 'junk', 'pem': 'nothing'}]
        self.assertEqual(hxcerts.record_found('device', 'FS01', found), 2)
        inv = hxcerts.inventory('FS01')
        self.assertEqual([i['location'] for i in inv], ['nginx /etc/ssl/old.pem', 'apache /etc/ssl/new.pem'])
        self.assertIn(('critical', 'Expires in 2 days'), [tuple(p) for p in inv[0]['problems']])
        self.assertIn(('warning', 'Self-signed'), [tuple(p) for p in inv[0]['problems']])
        self.assertEqual(inv[0]['paths'], {'cert_path': '/etc/ssl/old.pem'})
        # found again without the old one: it is dropped
        hxcerts.record_found('device', 'FS01', found[1:])
        self.assertEqual(len(hxcerts.inventory('FS01')), 1)
        hxcerts.record_found('device', 'FS01', found)
        sent, events = [], []
        state = self.dir / 'alerts.json'
        hxcerts.alerts(send=lambda *a: sent.append(a), emit=lambda *a, **k: events.append(a[0]), state_path=state)
        self.assertEqual(len(sent), 1)
        self.assertIn('old.example.com', sent[0][0])
        self.assertEqual(sent[0][2], 'critical')
        self.assertIn('FS01 nginx /etc/ssl/old.pem', sent[0][1])
        self.assertEqual(events, ['certificate.expiring'])
        hxcerts.alerts(send=lambda *a: sent.append(a), emit=lambda *a, **k: events.append(a[0]), state_path=state)
        self.assertEqual(len(sent), 1)   # once per certificate and level
        hxcerts.ca_create({}, 'ann')
        cid = hxcerts.create({'source': 'ca', 'name': 'Web', 'domains': 'web.example.com'}, 'ann')
        hxcerts.failed(cid, 'The CA said no')
        hxcerts.alerts(send=lambda *a: sent.append(a), emit=lambda *a, **k: events.append(a[0]), state_path=state)
        self.assertIn('renewal failed', sent[-1][0])
        self.assertIn('certificate.failed', events)
        self.assertGreater(hxcerts.get(cid)['next_try'], time.time() + 3000)
        s = hxcerts.summary()
        self.assertEqual((s['discovered'], s['found_expiring'], s['unmanaged'], s['failed']), (2, 1, 2, 1))

    def test_settings(self):
        self.assertEqual(hxcerts.settings()['renew_days'], 30)
        s = hxcerts.save_settings({'renew_days': 21, 'auto_discover': False, 'resolvers': '192.0.2.53, 2001:db8::53'}, 'ann')
        self.assertEqual((s['renew_days'], s['auto_discover'], s['resolvers']), (21, False, ['192.0.2.53', '2001:db8::53']))
        for bad in ({'renew_days': 0}, {'resolvers': 'dns.example.com'}, {'nope': 1}):
            with self.assertRaises(hxcerts.Error):
                hxcerts.save_settings(bad, 'ann')

    def test_restored_without_key_is_refused(self):
        hxcerts.ca_create({}, 'ann')
        hxvault.KEY.write_text(secrets.token_hex(32) + '\n')
        self.assertIn('does not belong', hxcerts.pair_problem(hxvault.KEY, hxcerts.DB))
        cid = None
        with self.assertRaisesRegex(hxcerts.Error, 'does not belong'):
            cid = hxcerts.create({'source': 'ca', 'name': 'Web', 'domains': 'web.example.com'}, 'ann')
            hxcerts.ca_issue(cid, 'ann')


# --------------------------------------------------------------------------------------------- stand-in ACME CA
class FakeAcme:
    """An ACME server in one function: checks nonces, URLs and ES256 signatures, validates DNS-01 against self.dns and
    HTTP-01 against self.web(token), and signs CSRs with its own CA."""
    BASE = 'https://acme.example.com'

    def __init__(self, workdir, eab=None):
        self.w = pathlib.Path(workdir)
        self.nonces, self.accounts, self.orders, self.authz, self.certs, self.revoked = set(), {}, {}, {}, {}, []
        self.dns, self.web, self.eab = {}, None, eab
        subprocess.run([OPENSSL, 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', str(self.w / 'ca.key'),
                        '-out', str(self.w / 'ca.pem'), '-subj', '/CN=Fake ACME Root', '-days', '30'], check=True, capture_output=True)
        self.n = 0

    def nonce(self):
        n = secrets.token_urlsafe(12)
        self.nonces.add(n)
        return n

    def __call__(self, method, url, body=None, headers=None):
        h = {'replay-nonce': self.nonce()}
        path = url[len(self.BASE):]
        if path == '/dir':
            return 200, h, json.dumps({'newNonce': self.BASE + '/nonce', 'newAccount': self.BASE + '/acct', 'newOrder': self.BASE + '/order',
                                       'revokeCert': self.BASE + '/revoke', 'meta': {'termsOfService': 'https://acme.example.com/terms',
                                                                                     'externalAccountRequired': bool(self.eab)}}).encode()
        if path == '/nonce':
            return 200, h, b''
        jws = json.loads(body)
        dec = lambda s: base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
        prot = json.loads(dec(jws['protected']))
        if prot.get('nonce') not in self.nonces:
            return 400, h, json.dumps({'type': 'urn:ietf:params:acme:error:badNonce', 'detail': 'bad nonce'}).encode()
        self.nonces.discard(prot['nonce'])
        assert prot['url'] == url and prot['alg'] == 'ES256'
        jwk = prot.get('jwk') or self.accounts[prot['kid']]
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(dec(jwk['x']), 'big'), int.from_bytes(dec(jwk['y']), 'big'), ec.SECP256R1()).public_key()
        sig = dec(jws['signature'])
        pub.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')),
                   (jws['protected'] + '.' + jws['payload']).encode(), ec.ECDSA(hashes.SHA256()))
        payload = json.loads(dec(jws['payload'])) if jws['payload'] else None
        thumb = hxacme.thumbprint(jwk)
        if path == '/acct':
            if self.eab:
                e = payload.get('externalAccountBinding')
                if not e or json.loads(dec(e['protected']))['kid'] != self.eab[0]:
                    return 403, h, json.dumps({'type': 'urn:ietf:params:acme:error:externalAccountRequired', 'detail': 'EAB required'}).encode()
            kid = self.BASE + '/acct/' + thumb[:8]
            self.accounts[kid] = jwk
            return 201, dict(h, location=kid), json.dumps({'status': 'valid'}).encode()
        assert 'kid' in prot
        if path == '/order':
            self.n += 1
            oid = str(self.n)
            auths = []
            for i, ident in enumerate(payload['identifiers']):
                aid = '%s-%d' % (oid, i)
                self.authz[aid] = {'identifier': ident, 'status': 'pending', 'thumb': thumb, 'token': secrets.token_urlsafe(24),
                                   'challenges': []}
                auths.append(self.BASE + '/authz/' + aid)
            self.orders[oid] = {'status': 'pending', 'authorizations': auths, 'finalize': self.BASE + '/finalize/' + oid, 'identifiers': payload['identifiers']}
            return 201, dict(h, location=self.BASE + '/order/' + oid), json.dumps(self.orders[oid]).encode()
        if path.startswith('/authz/'):
            a = self.authz[path[7:]]
            out = {'status': a['status'], 'identifier': a['identifier'],
                   'challenges': [{'type': t, 'url': self.BASE + '/chall/%s/%s' % (path[7:], t), 'token': a['token'], 'status': a['status']} for t in ('http-01', 'dns-01')]}
            return 200, h, json.dumps(out).encode()
        if path.startswith('/chall/'):
            aid, kind = path[7:].split('/')
            a = self.authz[aid]
            ka = a['token'] + '.' + a['thumb']
            name = a['identifier']['value'].lstrip('*.')
            if kind == 'dns-01':
                ok = hxacme.dns_value(ka) in self.dns.get('_acme-challenge.' + name, [])
            else:
                ok = self.web is not None and self.web(a['token']) == ka
            a['status'] = 'valid' if ok else 'invalid'
            return 200, h, json.dumps({'status': a['status'], 'url': url}).encode()
        if path.startswith('/order/'):
            o = self.orders[path[7:]]
            if o['status'] == 'pending' and all(self.authz[u.rsplit('/', 1)[1]]['status'] == 'valid' for u in o['authorizations']):
                o['status'] = 'ready'
            return 200, h, json.dumps(o).encode()
        if path.startswith('/finalize/'):
            oid = path[10:]
            o = self.orders[oid]
            if o['status'] != 'ready':
                return 403, h, json.dumps({'type': 'urn:ietf:params:acme:error:orderNotReady', 'detail': 'not ready'}).encode()
            (self.w / 'req.der').write_bytes(dec(payload['csr']))
            san = ','.join('DNS:' + i['value'] for i in o['identifiers'])
            (self.w / 'ext').write_text('subjectAltName=%s\nbasicConstraints=CA:FALSE\n' % san)
            pem = subprocess.run([OPENSSL, 'x509', '-req', '-inform', 'DER', '-in', str(self.w / 'req.der'), '-CA', str(self.w / 'ca.pem'), '-CAkey', str(self.w / 'ca.key'),
                                  '-set_serial', str(1000 + self.n), '-days', '20', '-extfile', str(self.w / 'ext')], capture_output=True, check=True).stdout.decode()
            self.certs[oid] = pem + (self.w / 'ca.pem').read_text()
            o['status'], o['certificate'] = 'valid', self.BASE + '/cert/' + oid
            return 200, h, json.dumps(o).encode()
        if path.startswith('/cert/'):
            return 200, h, self.certs[path[6:]].encode()
        if path == '/revoke':
            self.revoked.append(payload['certificate'])
            return 200, h, b''
        return 404, h, b'{}'


@unittest.skipIf(ec is None, 'cryptography not installed')
class Acme(Base):
    def test_client_issues_with_dns01(self):
        fake = FakeAcme(self.dir)
        key = hxcerts.new_key('ec256')
        with hxacme.Client(fake.BASE + '/dir', key, http=fake, sleep=lambda s: None) as c:
            kid = c.register('admin@example.com')
            self.assertTrue(kid.startswith(fake.BASE + '/acct/'))
            url, order = c.new_order(['www.example.com', '*.example.com'])
            for a_url in order['authorizations']:
                a = c.get(a_url)
                ch = next(x for x in a['challenges'] if x['type'] == 'dns-01')
                fake.dns.setdefault('_acme-challenge.' + a['identifier']['value'].removeprefix('*.'), []).append(hxacme.dns_value(c.key_authorization(ch['token'])))
                c.respond(ch['url'])
                c.wait(a_url, ('valid',))
            leaf_key = hxcerts.new_key('ec256')
            order = c.finalize(c.wait(url, ('ready',)), hxcerts.csr(leaf_key, ['www.example.com', '*.example.com']), url)
            certs = c.download(order['certificate'])
            self.assertEqual(hxcerts.parse(certs[0])['names'], ['www.example.com', '*.example.com'])
            self.assertTrue(hxcerts.key_matches(certs[0], leaf_key))
            c.revoke(certs[0], 4)
            self.assertEqual(len(fake.revoked), 1)

    def test_failed_validation_and_eab(self):
        fake = FakeAcme(self.dir, eab=('kid-1', base64.urlsafe_b64encode(b'k' * 32).decode().rstrip('=')))
        with hxacme.Client(fake.BASE + '/dir', hxcerts.new_key('ec256'), http=fake, sleep=lambda s: None) as c:
            with self.assertRaisesRegex(hxacme.Error, 'External Account Binding'):
                c.register()
            c.register('', 'kid-1', fake.eab[1])
            url, order = c.new_order(['www.example.com'])
            a = c.get(order['authorizations'][0])
            c.respond(a['challenges'][1]['url'])   # no TXT record published
            with self.assertRaisesRegex(hxacme.Error, 'failed'):
                c.wait(order['authorizations'][0], ('valid',))
        with self.assertRaisesRegex(hxacme.Error, 'P-256'):
            hxacme.Client(fake.BASE + '/dir', hxcerts.new_key('rsa2048'), http=fake)


# ---------------------------------------------------------------------------------------------------------- DNS
class FakeCloudflare:
    def __init__(self, world):
        self.world, self.records, self.calls = world, {}, []

    def __call__(self, method, url, body=None, headers=None):
        self.calls.append((method, url))
        assert headers['Authorization'] == 'Bearer cf-token-123456'
        if '/zones?' in url:
            return 200, json.dumps({'result': [{'id': 'z1'}] if 'name=example.com' in url else []}).encode()
        if method == 'POST':
            d = json.loads(body)
            rid = secrets.token_hex(4)
            self.records[rid] = (d['name'], d['content'])
            self.world.setdefault(d['name'], []).append(d['content'])
            return 200, json.dumps({'result': {'id': rid}}).encode()
        if method == 'DELETE':
            name, value = self.records.pop(url.rsplit('/', 1)[1])
            self.world[name].remove(value)
            return 200, b'{}'
        if url.endswith('/user/tokens/verify'):
            return 200, b'{"result": {"status": "active"}}'
        return 404, b'{}'


class Dns(Base):
    def test_cloudflare(self):
        world = {}
        cf = FakeCloudflare(world)
        p = hxdns.Provider({'kind': 'cloudflare', 'config': {}, 'secret': {'token': 'cf-token-123456'}}, http=cf)
        h = p.set('_acme-challenge.www.example.com', ['v1', 'v2'])
        self.assertEqual(world['_acme-challenge.www.example.com'], ['v1', 'v2'])
        self.assertTrue(p.clear('_acme-challenge.www.example.com', h))
        self.assertEqual(world['_acme-challenge.www.example.com'], [])
        self.assertIn('valid', p.test())
        self.assertIn('example.com', p.test('www.example.com'))
        with self.assertRaisesRegex(hxcerts.Error, 'no zone'):
            p.set('_acme-challenge.www.example.org', ['x'])

    def test_route53_signs_requests(self):
        seen = []

        def http(method, url, body=None, headers=None):
            seen.append((method, url, headers))
            if 'hostedzonesbyname' in url:
                return 200, (b'<?xml version="1.0"?><ListHostedZonesByNameResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><HostedZones>'
                             b'<HostedZone><Id>/hostedzone/Z123456789</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>'
                             b'</HostedZones></ListHostedZonesByNameResponse>')
            return 200, b'<ChangeResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"/>'
        cfg, secret = hxdns.check_config('route53', {'access_key': 'AKIAEXAMPLE1234567', 'secret_key': 'abcdefghijklmnopqrstuvwxyz0123456789ABCD'})
        p = hxdns.Provider({'kind': 'route53', 'config': cfg, 'secret': secret}, http=http)
        h = p.set('_acme-challenge.www.example.com', ['v1'])
        self.assertEqual(h['zone'], 'Z123456789')
        method, url, headers = seen[-1]
        self.assertEqual((method, url), ('POST', 'https://route53.amazonaws.com/2013-04-01/hostedzone/Z123456789/rrset'))
        self.assertRegex(headers['Authorization'], r'^AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE1234567/\d{8}/us-east-1/route53/aws4_request, SignedHeaders=host;x-amz-date, Signature=[0-9a-f]{64}$')

    def test_hetzner_console_dns(self):
        """HX DNS 1.1: Hetzner DNS through the Cloud API (zones and rrsets)."""
        rrsets, seen = {}, []

        def http(method, url, body=None, headers=None):
            seen.append((method, url, headers))
            assert headers['Authorization'] == 'Bearer hz-token-123456'
            path = url[len(hxdns.HZ):]
            d = json.loads(body) if body else {}
            if method == 'GET' and path == '/zones/example.com':
                return 200, b'{"zone": {"name": "example.com"}}'
            if method == 'GET' and path.startswith('/zones/'):
                if path.startswith('/zones/example.com/rrsets/'):
                    k = path.split('/rrsets/')[1]
                    return (200, json.dumps({'rrset': rrsets[k]}).encode()) if k in rrsets else (404, b'{}')
                return 404, b'{}'
            if method == 'POST' and path == '/zones/example.com/rrsets':
                rrsets[d['name'] + '/TXT'] = {'records': d['records']}; return 201, b'{}'
            if method == 'POST' and path.endswith('/actions/add_records'):
                k = path.split('/rrsets/')[1][:-len('/actions/add_records')]
                if k not in rrsets: return 404, b'{}'
                rrsets[k]['records'] += d['records']; return 201, b'{}'
            if method == 'POST' and path.endswith('/actions/remove_records'):
                k = path.split('/rrsets/')[1][:-len('/actions/remove_records')]
                gone = {r['value'] for r in d['records']}
                rrsets[k]['records'] = [r for r in rrsets[k]['records'] if r['value'] not in gone]; return 201, b'{}'
            if method == 'DELETE':
                rrsets.pop(path.split('/rrsets/')[1]); return 201, b'{}'
            return 404, b'{}'
        cfg, secret = hxdns.check_config('hetzner', {'token': 'hz-token-123456'})
        p = hxdns.Provider({'kind': 'hetzner', 'config': cfg, 'secret': secret}, http=http)
        h = p.set('_acme-challenge.www.example.com', ['v1', 'v2'])
        self.assertEqual([r['value'] for r in rrsets['_acme-challenge.www/TXT']['records']], ['"v1"', '"v2"'])
        p.set('_acme-challenge.www.example.com', ['v3'])               # added to the existing set
        self.assertEqual(len(rrsets['_acme-challenge.www/TXT']['records']), 3)
        self.assertTrue(p.clear('_acme-challenge.www.example.com', h))   # others stay
        self.assertEqual([r['value'] for r in rrsets['_acme-challenge.www/TXT']['records']], ['"v3"'])
        self.assertIn('example.com', p.test('www.example.com'))
        with self.assertRaisesRegex(hxcerts.Error, 'no zone'):
            p.set('_acme-challenge.www.example.org', ['x'])

    def test_desec(self):
        world, seen = {}, []

        def http(method, url, body=None, headers=None):
            seen.append((method, url))
            assert headers['Authorization'] == 'Token desec-token-123456'
            path = url[len(hxdns.DESEC):]
            if method == 'GET' and path.startswith('/domains/?owns_qname='):
                q = urllib.parse.unquote(path.split('=', 1)[1])
                return 200, json.dumps([{'name': 'example.com', 'minimum_ttl': 3600}] if q.endswith('.example.com') else []).encode()
            if method == 'GET' and '/rrsets/' in path:
                k = path.split('/rrsets/')[1]
                return (200, json.dumps({'records': world[k]}).encode()) if world.get(k) else (404, b'{}')
            if method == 'PUT' and path == '/domains/example.com/rrsets/':
                for r in json.loads(body):
                    world['%s/TXT/' % (r['subname'] or '@')] = r['records']
                    assert r['ttl'] == 3600
                return 200, b'[]'
            return 404, b'{}'
        cfg, secret = hxdns.check_config('desec', {'token': 'desec-token-123456'})
        p = hxdns.Provider({'kind': 'desec', 'config': cfg, 'secret': secret}, http=http)
        h = p.set('_acme-challenge.example.com', ['v1'])
        self.assertEqual(world['_acme-challenge/TXT/'], ['"v1"'])
        p.set('_acme-challenge.example.com', ['v2'])
        self.assertTrue(p.clear('_acme-challenge.example.com', h))
        self.assertEqual(world['_acme-challenge/TXT/'], ['"v2"'])
        with self.assertRaisesRegex(hxcerts.Error, 'no domain'):
            p.set('_acme-challenge.example.org', ['x'])

    def test_rfc2136_signed_update(self):
        import base64, hmac as _hmac, hashlib as _hashlib, struct
        key = base64.b64encode(b'k' * 32).decode()
        cfg, secret = hxdns.check_config('rfc2136', {'server': 'ns1.example.com', 'zone': 'Example.com.', 'key_name': 'acme-update', 'secret': key})
        self.assertEqual(cfg, {'server': 'ns1.example.com', 'port': 53, 'zone': 'example.com', 'key_name': 'acme-update', 'algorithm': 'hmac-sha256'})
        self.assertEqual(secret, {'secret': key})
        seen, answer = [], {'rcode': 0, 'tsig_error': 0}

        def dns(server, port, msg):
            seen.append(msg)
            qid, flags, zo, pr, up, ad = struct.unpack('>HHHHHH', msg[:12])
            self.assertEqual((server, port, flags >> 11, zo, pr, ad), ('ns1.example.com', 53, 5, 1, 0, 1))
            # check the TSIG MAC (RFC 8945): the message without the TSIG record, then the TSIG variables
            kw = hxdns._qname('acme-update'); i = msg.rindex(kw + struct.pack('>HHI', 250, 255, 0))
            rd = msg[i + len(kw) + 10:]; alg = hxdns._qname('hmac-sha256')
            self.assertTrue(rd.startswith(alg)); t = rd[len(alg):]
            mlen = struct.unpack('>H', t[8:10])[0]; mac = t[10:10 + mlen]
            var = kw + struct.pack('>HI', 255, 0) + alg + t[:8] + struct.pack('>HH', 0, 0)
            plain = msg[:10] + struct.pack('>H', 0) + msg[12:i]
            self.assertEqual(mac, _hmac.new(b'k' * 32, plain + var, _hashlib.sha256).digest())
            out = struct.pack('>HHHHHH', qid, 0x8000 | (5 << 11) | answer['rcode'], 0, 0, 0, 1 if answer['tsig_error'] else 0)
            if answer['tsig_error']:
                tr = alg + struct.pack('>HIHH', 0, 0, 300, 0) + struct.pack('>HHH', qid, answer['tsig_error'], 0)
                out += kw + struct.pack('>HHIH', 250, 255, 0, len(tr)) + tr
            return out
        p = hxdns.Provider({'kind': 'rfc2136', 'config': cfg, 'secret': secret}, dns=dns)
        h = p.set('_acme-challenge.www.example.com', ['v1', 'v2'])
        self.assertEqual(struct.unpack('>H', seen[-1][8:10])[0], 2)
        self.assertIn(b'\x02v1', seen[-1])
        self.assertTrue(p.clear('_acme-challenge.www.example.com', h))
        self.assertIn(struct.pack('>HHI', 16, 254, 0), seen[-1])          # delete that value: class NONE
        self.assertIn('accepted the TSIG key', p.test())
        answer.update(rcode=9, tsig_error=16)
        with self.assertRaisesRegex(hxcerts.Error, 'BADSIG'):
            p.test()
        answer.update(rcode=5, tsig_error=0)
        with self.assertRaisesRegex(hxcerts.Error, 'REFUSED'):
            p.set('_acme-challenge.example.com', ['x'])
        with self.assertRaisesRegex(hxcerts.Error, 'not in the zone'):
            p.set('_acme-challenge.example.org', ['x'])
        for bad in ({'secret': 'not base64!!!!!!!!'}, {'algorithm': 'hmac-md5'}, {'zone': ''}, {'server': 'bad server'}, {'port': 70000}):
            with self.assertRaises(hxcerts.Error):
                hxdns.check_config('rfc2136', dict({'server': 'ns1.example.com', 'zone': 'example.com', 'key_name': 'k', 'secret': key}, **bad))

    def test_azure_dns(self):
        world, seen = {}, []
        g = '00000000-0000-4000-8000-00000000000%d'
        base = hxdns.AZ + '/subscriptions/%s/resourceGroups/dns-rg/providers/Microsoft.Network/dnsZones/' % (g % 3)

        def http(method, url, body=None, headers=None):
            seen.append((method, url, headers))
            if url.startswith(hxdns.AZ_LOGIN):
                self.assertIn(b'client_secret=az-secret-123', body)
                return 200, json.dumps({'access_token': 'tok'}).encode()
            self.assertEqual(headers['Authorization'], 'Bearer tok')
            path = url[len(base):].split('?')[0]
            if path == 'example.com':
                return 200, b'{}'
            if path.startswith('example.com/TXT/'):
                rel = urllib.parse.unquote(path.split('/TXT/')[1])
                if method == 'GET':
                    return (200, json.dumps({'etag': 'e1', 'properties': {'TTL': 60, 'TXTRecords': [{'value': [v]} for v in world[rel]]}}).encode()) if rel in world else (404, b'')
                if method == 'PUT':
                    self.assertIn('If-Match' if rel in world else 'If-None-Match', headers)
                    world[rel] = [r['value'][0] for r in json.loads(body)['properties']['TXTRecords']]; return 200, b'{}'
                if method == 'DELETE':
                    world.pop(rel); return 200, b''
            return 404, b''
        d = {'tenant': g % 1, 'client_id': g % 2, 'subscription': g % 3, 'resource_group': 'dns-rg', 'client_secret': 'az-secret-123'}
        cfg, secret = hxdns.check_config('azure', d)
        self.assertNotIn('client_secret', cfg)
        p = hxdns.Provider({'kind': 'azure', 'config': cfg, 'secret': secret}, http=http)
        h1 = p.set('_acme-challenge.example.com', ['v1'])
        p.set('_acme-challenge.example.com', ['v2'])
        self.assertEqual(world['_acme-challenge'], ['v1', 'v2'])
        self.assertTrue(p.clear('_acme-challenge.example.com', h1))
        self.assertEqual(world['_acme-challenge'], ['v2'])
        self.assertTrue(p.clear('_acme-challenge.example.com', {'zone': 'example.com', 'rel': '_acme-challenge', 'values': ['v2']}))
        self.assertNotIn('_acme-challenge', world)
        self.assertEqual(sum(1 for m, u, _ in seen if u.startswith(hxdns.AZ_LOGIN)), 1)   # one token per provider object
        with self.assertRaisesRegex(hxcerts.Error, 'no zone'):
            p.set('_acme-challenge.example.org', ['x'])
        with self.assertRaisesRegex(hxcerts.Error, 'tenant'):
            hxdns.check_config('azure', dict(d, tenant='contoso'))

    def test_config_checks_and_secrets(self):
        with self.assertRaisesRegex(hxcerts.Error, 'token'):
            hxdns.check_config('cloudflare', {})
        cfg, secret = hxdns.check_config('acmedns', {'url': 'https://auth.example.com', 'username': 'u' * 12, 'password': 'p' * 20, 'subdomain': 's' * 12,
                                                     'fulldomain': 'sss.auth.example.com'})
        self.assertNotIn('password', cfg)
        did = hxcerts.dns_add({'kind': 'cloudflare', 'token': 'cf-token-123456', 'name': 'CF'}, 'ann')
        self.assertNotIn(b'cf-token-123456', hxcerts.DB.read_bytes())
        self.assertEqual(hxcerts.dns_provider(did)['secret'], {'token': 'cf-token-123456'})
        self.assertNotIn('secret', hxcerts.dns_list()[0])

    def test_txt_lookup(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(('127.0.0.1', 0))
        port = srv.getsockname()[1]

        def answer():
            q, addr = srv.recvfrom(512)
            qid = q[:2]
            question = q[12:]
            rdata = bytes([5]) + b'hello' + bytes([6]) + b' world'
            ans = b'\xc0\x0c' + struct.pack('>HHIH', 16, 1, 60, len(rdata)) + rdata
            srv.sendto(qid + struct.pack('>HHHHH', 0x8180, 1, 1, 0, 0) + question + ans, addr)
        t = threading.Thread(target=answer)
        t.start()
        try:
            self.assertEqual(hxdns.txt_lookup('_acme-challenge.example.com', ['127.0.0.1'], 2, port), ['hello world'])
        finally:
            t.join(3)
            srv.close()
        self.assertIsNone(hxdns.txt_lookup('example.com', ['not-an-ip']))
        sleeps = []
        self.assertIn('could not be checked', hxdns.wait_for([('a.example.com', 'v')], ['192.0.2.53'], 40, sleep=sleeps.append, lookup=lambda n, r: None))
        self.assertEqual(sum(sleeps), 40)
        with self.assertRaisesRegex(hxcerts.Error, 'still not visible'):
            hxdns.wait_for([('a.example.com', 'v')], ['192.0.2.53'], 0, sleep=lambda s: None, lookup=lambda n, r: ['other']) if False else \
                hxdns.wait_for([('a.example.com', 'v')], ['192.0.2.53'], -300, sleep=lambda s: None, lookup=lambda n, r: ['other'])


# ------------------------------------------------------------------------------------------------------ SSL scan
class Scan(Base):
    def test_scan_local_tls_server(self):
        cert, key = self.selfsigned(('scan.example.com',), days=5, kind='rsa')
        (self.dir / 'c.pem').write_text(cert)
        (self.dir / 'k.pem').write_text(key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.dir / 'c.pem', self.dir / 'k.pem')
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(20)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except OSError:
                    continue
                try:
                    with ctx.wrap_socket(conn, server_side=True) as s:
                        s.settimeout(1)
                        try:
                            s.recv(1)
                        except OSError:
                            pass
                except (ssl.SSLError, OSError):
                    pass
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            r = hxsslscan.scan_one('127.0.0.1', port, 'www.example.com', timeout=3)
            self.assertEqual(r['sni'], 'www.example.com')
            self.assertFalse(r['trusted'])
            self.assertFalse(r['name_ok'])
            self.assertTrue(r['protocols']['TLSv1.2'] or r['protocols']['TLSv1.3'])
            p = hxsslscan.findings(r)
            self.assertIn(('critical', 'Name www.example.com is not in the certificate'), p)
            found = hxsslscan.scan({'id': 1, 'target': '127.0.0.1', 'ports': [port, 1], 'sni': 'scan.example.com'}, timeout=3)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]['location'], '127.0.0.1:%d' % port)
            hxcerts.record_found('scan', 'scan:1', found)
            inv = hxcerts.inventory()
            self.assertEqual(len(inv), 1)
            self.assertIn('critical', [x[0] for x in inv[0]['problems']])
        finally:
            stop.set()
            t.join(2)
            srv.close()
        self.assertIsNone(hxsslscan.scan_one('127.0.0.1', 1, '', timeout=1))

    def test_targets(self):
        self.assertEqual(hxsslscan.target_of('192.0.2.0/24'), '192.0.2.0/24')
        self.assertEqual(len(hxsslscan.expand('192.0.2.0/30')), 2)
        with self.assertRaisesRegex(hxcerts.Error, '1024'):
            hxsslscan.target_of('192.0.2.0/16')
        self.assertEqual(hxsslscan.ports_of('443, 8443 443'), [443, 8443])
        with self.assertRaises(hxcerts.Error):
            hxsslscan.ports_of('0')


# --------------------------------------------------------------------------------------------------- permissions
class Permissions(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'), mock.patch.object(hxapprovals, 'DB', self.dir / 'approvals.sqlite3')]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_classify(self):
        c = lambda path, body=None: hxrbac.classify('remote', API + path, body or {})
        self.assertEqual(c('certs/create'), ('certs.manage', []))
        self.assertEqual(c('certs/export', {'id': 1}), ('certs.keys', []))
        self.assertEqual(c('targets/add', {'id': 1, 'host': 'FS01'}), ('certs.deploy', ['FS01']))
        self.assertEqual(c('certs/deploy', {'id': 1, 'hosts': ['FS01', 'WS-101']}), ('certs.deploy', ['FS01', 'WS-101']))
        self.assertEqual(c('discover', {'host': 'FS01'}), ('certs.deploy', ['FS01']))
        for path in ('adcs/find', 'adcs/add', 'adcs/test', 'adcs/delete'):
            self.assertEqual(c(path, {'host': 'DC01'}), ('certs.manage', []))
        for admin in ('certs/delete', 'ca/delete', 'whatever'):
            self.assertEqual(c(admin), ('admin', []))
        self.assertEqual(hxrbac.PERMISSIONS['certs.deploy'][1], 'device')
        for p in ('certs.manage', 'certs.deploy', 'certs.keys'):
            self.assertIn(p, hxrbac.APPROVABLE)

    def test_gate(self):
        role = lambda perms, approval=(): {'name': 'R' + perms[0], 'description': '', 'permissions': perms, 'groups': None, 'clients': None, 'approval': list(approval)}
        (self.dir / 'roles.json').write_text(json.dumps({'roles': {'c00000001': role(['certs.manage']), 'c00000002': role(['certs.keys'], ['certs.keys'])}, 'admin_approval': []}))
        mgr = {'user': 'mo', 'role': 'custom', 'role_id': 'c00000001'}
        keys = {'user': 'kim', 'role': 'custom', 'role_id': 'c00000002'}
        self.assertIsNone(hxrbac.gate(mgr, 'remote', API + 'certs/issue', {'id': 1}))
        self.assertIn('Install certificates', hxrbac.gate(mgr, 'remote', API + 'targets/deploy', {'id': 1, 'host': 'FS01'}).message)
        self.assertEqual(hxrbac.gate(keys, 'remote', API + 'certs/export', {'id': 1, 'fmt': 'pfx'}).status, 409)   # four-eyes
        self.assertEqual(hxrbac.gate(mgr, 'remote', API + 'certs/delete', {'id': 1}).status, 403)
        self.assertEqual(hxrbac.gate({'user': 'v', 'role': 'viewer'}, 'remote', API + 'certs/create', {}).status, 403)


# -------------------------------------------------------------------------------------------------- broker routes
def local_linux_args(size, timeout):
    return ['/bin/bash', '-c', 'f=$(mktemp) || exit 125; head -c %d >"$f"; timeout %d /bin/bash "$f" </dev/null 2>&1; rc=$?; rm -f "$f"; exit $rc' % (size, timeout)]


class FakeLib:
    def fleet(self, now):
        return {'agents': []}, [{'name': 'FS01', 'kind': 'linux'}, {'name': 'WS-101', 'kind': 'windows'}]

    def status(self, host, kind, data, now):
        return ('bash', None) if host == 'FS01' else (None, 'Offline or not reporting')

    def route(self, host):
        return 'bash' if host == 'FS01' else None

    def linux_args(self, host, size, timeout):
        return local_linux_args(size, timeout)

    def linux_path(self, host):
        return 'ssh'


class FakeBroker:
    def session(self, r):
        return ('t', (0, 'ann'))


class RouteHarness(Base):
    """The broker routes in a test server, with the Linux device program run locally."""
    def setUp(self):
        super().setUp()
        self.bin = self.dir / 'bin'
        self.bin.mkdir()
        self.fake = FakeAcme(self.dir)
        self.world = self.fake.dns
        self.cf = FakeCloudflare(self.world)
        self.patches2 = [mock.patch.object(CM, 'DISABLED', self.dir / 'off'), mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'),
                         mock.patch.object(hxacme.Client, '_http', lambda s, *a, **k: self.fake(*a, **k)), mock.patch.object(hxdns, '_http', self.cf)]
        for p in self.patches2:
            p.start()
        hxcerts.save_settings({'resolvers': [], 'dns_wait': 0, 'auto_discover': False}, 'ann')
        self.program = CM.program

    def tearDown(self):
        for p in self.patches2:
            p.stop()
        super().tearDown()

    def local_program(self, kind, args):
        p = self.program(kind, args)
        return p.replace("'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'", "'PATH': %r" % (str(self.bin) + ':/usr/bin:/bin'))

    def fakebin(self, name, body):
        f = self.bin / name
        f.write_text('#!/bin/sh\n' + body + '\n')
        f.chmod(0o755)

    def call(self, steps, session=None, after=None):
        async def go():
            app = web.Application(client_max_size=4096)
            g = {'HOME': self.dir, 'ops_identity': lambda h: session or {'user': 'ann', 'role': 'admin'}, 'HX_CERTS_LOOP': False}
            with mock.patch.object(CM, 'program', self.local_program):
                certs = CM.routes(app, '/updates/remote/', FakeBroker(), g, FakeLib())
                certs.sleep = lambda s: asyncio.sleep(0)
                async with TestClient(TestServer(app)) as c:
                    out = []
                    for method, path, body in steps:
                        if method == 'WAIT':
                            for t in list(certs.jobs.values()):
                                await t
                            continue
                        if method == 'RAW':
                            r = await c.post(API + path, data=json.dumps(body), headers={'Content-Type': 'text/plain'})
                        else:
                            r = await (c.get(API + path) if method == 'GET' else c.post(API + path, json=body))
                        out.append((r.status, await r.json() if r.content_type == 'application/json' else await r.read()))
                    if after:
                        await after(certs)
                    return out
        return asyncio.run(go())


@unittest.skipIf(aiohttp is None or ec is None, 'aiohttp or cryptography not installed')
class Routes(RouteHarness):
    def test_acme_dns01_issue_and_install(self):
        dest = self.dir / 'srv'
        res = self.call([
            ('RAW', 'accounts/add', {'preset': 'custom', 'directory': FakeAcme.BASE + '/dir', 'email': 'admin@example.com', 'agree': True}),
            ('POST', 'dns/add', {'kind': 'cloudflare', 'token': 'cf-token-123456', 'name': 'CF'}),
            ('POST', 'certs/create', {'source': 'acme', 'name': 'Web', 'domains': 'www.example.com\n*.example.com', 'account': 1,
                                      'challenge': {'type': 'dns-01', 'dns': 1}}),
            ('WAIT', '', None),
            ('GET', 'cert?id=1', None),
            ('POST', 'targets/add', {'id': 1, 'host': 'FS01', 'kind': 'file', 'deploy': True,
                                     'options': {'fullchain_path': str(dest / 'fullchain.pem'), 'key_path': str(dest / 'privkey.pem')}}),
            ('GET', 'overview', None), ('GET', 'download?id=1&fmt=fullchain', None),
            ('POST', 'certs/export', {'id': 1, 'fmt': 'key'}),
            ('POST', 'certs/revoke', {'id': 1, 'reason': 'superseded'}),
        ])
        (s1, acct), (s2, dns), (s3, made), (s4, cert), (s5, tgt), (s6, ov), (s7, chain), (s8, key), (s9, rev) = res
        self.assertEqual(s1, 200, acct)
        self.assertEqual(s2, 200, dns)
        self.assertEqual(s3, 200, made)
        self.assertEqual(cert['state'], 'issued', cert)
        self.assertEqual(cert['domains'], ['www.example.com', '*.example.com'])
        self.assertEqual(self.world['_acme-challenge.example.com'], [])   # records removed afterwards
        self.assertEqual(s5, 200, tgt)
        if os.geteuid() == 0:
            self.assertIn('installed', tgt['message'])
            self.assertEqual((dest / 'privkey.pem').stat().st_mode & 0o777, 0o600)
            self.assertIn('BEGIN CERTIFICATE', (dest / 'fullchain.pem').read_text())
            self.assertEqual(ov['summary']['targets_ok'], 1)
        self.assertEqual(ov['summary']['managed'], 1)
        self.assertNotIn('PRIVATE KEY', json.dumps(ov))
        self.assertEqual(chain.count(b'BEGIN CERTIFICATE'), 2)
        self.assertEqual(s8, 400)   # the audit log is not running here: no key without an audit record
        self.assertIn('audit log', key['error'])
        self.assertEqual(s9, 200, rev)
        self.assertEqual(len(self.fake.revoked), 1)

    def test_acme_http01_on_a_device_and_manual_dns(self):
        root = self.dir / 'www'
        root.mkdir()
        self.fake.web = lambda token: (root / '.well-known/acme-challenge' / token).read_text() if (root / '.well-known/acme-challenge' / token).exists() else None
        res = self.call([
            ('RAW', 'accounts/add', {'preset': 'custom', 'directory': FakeAcme.BASE + '/dir', 'agree': True}),
            ('POST', 'certs/create', {'source': 'acme', 'name': 'Web', 'domains': 'www.example.com', 'account': 1,
                                      'challenge': {'type': 'http-01', 'host': 'FS01', 'webroot': str(root)}}),
            ('WAIT', '', None), ('GET', 'cert?id=1', None),
            ('POST', 'dns/add', {'kind': 'manual', 'name': 'By hand'}),
            ('POST', 'certs/create', {'source': 'acme', 'name': 'Mail', 'domains': 'mail.example.com', 'account': 1, 'challenge': {'type': 'dns-01', 'dns': 1}}),
            ('WAIT', '', None), ('GET', 'cert?id=2', None),
        ])
        self.assertEqual(res[2][1]['state'], 'issued', res[2][1])
        self.assertEqual(list((root / '.well-known/acme-challenge').iterdir()), [])   # the answer file was removed
        waiting = res[5][1]
        self.assertEqual(waiting['state'], 'waiting_dns', waiting)
        rec, = waiting['waiting']
        self.assertEqual(rec['name'], '_acme-challenge.mail.example.com')
        self.world.setdefault(rec['name'], []).append(rec['value'])
        res = self.call([('POST', 'certs/continue', {'id': 2}), ('WAIT', '', None), ('GET', 'cert?id=2', None)])
        self.assertEqual(res[0][0], 200, res[0][1])
        self.assertEqual(res[1][1]['state'], 'issued', res[1][1])

    def test_import_ca_discover_and_scope(self):
        cert, key = self.selfsigned(('legacy.example.com',))
        conf = self.dir / 'nginx'
        conf.mkdir()
        (conf / 'site.pem').write_text(cert)
        (conf / 'site.key').write_text(key)
        self.fakebin('nginx', 'echo "# configuration file %s/nginx.conf:"\necho "server { listen 443 ssl; server_name legacy.example.com;"\n'
                              'echo "  ssl_certificate %s/site.pem; ssl_certificate_key %s/site.key; }"' % (conf, conf, conf))
        res = self.call([
            ('RAW', 'certs/import', {'name': 'Legacy', 'cert': cert, 'key': key}),
            ('POST', 'ca/create', {'name': 'Example CA'}),
            ('POST', 'certs/create', {'source': 'ca', 'name': 'Fs01', 'domains': 'fs01 fs01.corp.example.com 192.0.2.7'}),
            ('WAIT', '', None),
            ('POST', 'discover', {'host': 'FS01'}),
            ('GET', 'inventory?host=FS01', None),
            ('POST', 'discover', {'host': 'WS-101'}),
            ('POST', 'targets/add', {'id': 1, 'host': 'WS-101', 'kind': 'nginx'}),
            ('POST', 'certs/deploy', {'id': 2, 'hosts': ['WS-101']}),
            ('GET', 'download?fmt=ca', None), ('GET', 'download?fmt=crl', None),
            ('POST', 'certs/delete', {'id': 1}),
        ])
        (s1, imp), (s2, ca), (s3, made), (s4, disc), (s5, inv), (s6, off), (s7, wrong), (s8, nohosts), (s9, capem), (s10, crl), (s11, deleted) = res
        self.assertEqual(s1, 200, imp)
        self.assertEqual(s2, 200, ca)
        self.assertEqual(s4, 200, disc)
        self.assertEqual(disc['count'], 1)
        row, = inv['inventory']
        self.assertEqual((row['kind'], row['usage'], row['managed']['name']), ('nginx', 'legacy.example.com', 'Legacy'))
        self.assertEqual(row['paths'], {'cert_path': str(conf / 'site.pem'), 'key_path': str(conf / 'site.key')})
        self.assertNotIn('PRIVATE KEY', json.dumps(inv))
        self.assertIn('Offline', off['error'])
        self.assertEqual(s7, 400, wrong)
        self.assertIn('needs a Linux device', wrong['error'])
        self.assertIn('Add a place', nohosts['error'])
        self.assertIn(b'BEGIN CERTIFICATE', capem)
        self.assertIn(b'BEGIN X509 CRL', crl)
        self.assertEqual(s11, 200)
        # Read-only sees the page; a role without the permission does not
        (self.dir / 'roles.json').write_text(json.dumps({'roles': {'c00000001': {'name': 'Help', 'description': '', 'permissions': ['remote'], 'groups': None,
                                                                                 'clients': None, 'approval': []}}, 'admin_approval': []}))
        (s, d), = self.call([('GET', 'overview', None)], session={'user': 'v', 'role': 'viewer'})
        self.assertEqual(s, 200)
        self.assertFalse(d['can_manage'])
        (s, d), = self.call([('GET', 'overview', None)], session={'user': 'h', 'role': 'custom', 'role_id': 'c00000001'})
        self.assertEqual(s, 400)

    @unittest.skipUnless(hasattr(os, 'geteuid') and os.geteuid() == 0, 'installing files needs root (as on the device)')
    def test_linux_install_rolls_back_on_a_failed_check(self):
        dest = self.dir / 'etc'
        dest.mkdir()
        old = '-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n'   # only certificate files are replaced
        (dest / 'fullchain.pem').write_text(old)
        self.fakebin('nginx', 'if [ "$1" = -t ]; then echo "nginx: [emerg] cannot load certificate"; exit 1; fi')
        self.fakebin('systemctl', 'exit 0')
        hxcerts.ca_create({}, 'ann')
        res = self.call([('POST', 'certs/create', {'source': 'ca', 'name': 'Web', 'domains': 'web.example.com'}), ('WAIT', '', None),
                         ('POST', 'targets/add', {'id': 1, 'host': 'FS01', 'kind': 'nginx', 'deploy': True,
                                                  'options': {'cert_path': str(dest / 'fullchain.pem'), 'key_path': str(dest / 'privkey.pem')}}),
                         ('GET', 'cert?id=1', None)])
        self.assertIn('configuration check failed', res[1][1]['message'])
        self.assertEqual((dest / 'fullchain.pem').read_text(), old)
        self.assertFalse((dest / 'privkey.pem').exists())
        self.assertEqual(res[2][1]['targets'][0]['result'], 'failed')


class FakeWindowsLib(FakeLib):
    """FS01 (Linux) and DC01, a domain-joined Windows device that is online."""
    def fleet(self, now):
        return {'agents': []}, [{'name': 'FS01', 'kind': 'linux'}, {'name': 'DC01', 'kind': 'windows'}, {'name': 'WS-101', 'kind': 'windows'}]

    def status(self, host, kind, data, now):
        return ('bash', None) if host == 'FS01' else ('powershell', None) if host == 'DC01' else (None, 'Offline or not reporting')


class FakeAdcs:
    """A Windows Server CA behind certificates_windows.ps1: answers adcs_* like the device program, signing CSRs with
    its own CA. hold=True keeps requests pending until approve()."""
    CONFIG = 'ca01.corp.example.com\\Example Issuing CA'

    def __init__(self, workdir, hold=False):
        self.w = pathlib.Path(workdir)
        self.hold, self.pending, self.calls, self.revoked = hold, {}, [], []
        subprocess.run([OPENSSL, 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', str(self.w / 'adcs.key'),
                        '-out', str(self.w / 'adcs.pem'), '-subj', '/CN=Example Issuing CA', '-days', '30'], check=True, capture_output=True)
        self.n = 6

    def sign(self, csr):
        (self.w / 'req.csr').write_text(csr)
        subprocess.run([OPENSSL, 'x509', '-req', '-in', str(self.w / 'req.csr'), '-CA', str(self.w / 'adcs.pem'), '-CAkey', str(self.w / 'adcs.key'),
                        '-copy_extensions', 'copy', '-days', '20', '-out', str(self.w / 'leaf.pem')], check=True, capture_output=True)
        return (self.w / 'leaf.pem').read_text()

    def issued(self, rid, csr):
        return {'ok': True, 'disposition': 'issued', 'request_id': rid, 'cert': self.sign(csr), 'chain': [(self.w / 'adcs.pem').read_text()], 'message': 'Issued'}

    def approve(self):
        self.hold = False

    async def __call__(self, certs, host, action, operator, **a):
        self.calls.append((host, action, a))
        if host != 'DC01':
            raise device_tools_refused('Device not available')
        if action == 'adcs_find':
            return {'ok': True, 'cas': [{'config': self.CONFIG, 'name': 'Example Issuing CA', 'host': 'ca01.corp.example.com', 'templates': ['WebServer', 'Machine']}]}
        if action == 'adcs_test':
            return {'ok': True, 'name': 'Example Issuing CA', 'templates': ['WebServer', 'Machine'], 'message': 'Connected to Example Issuing CA'}
        assert a['config'] == self.CONFIG
        if action == 'adcs_submit':
            if a['template'] != 'WebServer' and a['template'] != 'Machine':
                return {'ok': True, 'disposition': 'denied', 'request_id': 5, 'status': '0x80094800', 'message': 'The requested certificate template is not supported by this CA.'}
            self.n += 1
            if self.hold:
                self.pending[self.n] = a['csr']
                return {'ok': True, 'disposition': 'pending', 'request_id': self.n, 'message': 'Taken Under Submission'}
            return self.issued(self.n, a['csr'])
        if action == 'adcs_retrieve':
            rid = a['request_id']
            if self.hold:
                return {'ok': True, 'disposition': 'pending', 'request_id': rid, 'message': 'Taken Under Submission'}
            return self.issued(rid, self.pending.pop(rid))
        if action == 'adcs_revoke':
            raise device_tools_refused('Access denied: CertificateAuthority.Admin.RevokeCertificate')
        raise AssertionError(action)


def device_tools_refused(msg):
    return CM.Refused(msg)


class Directories(Base):
    def test_every_ca_is_complete(self):
        cas = hxcerts.directories()
        groups = {g['key'] for g in cas['groups']}
        self.assertGreaterEqual(len(cas['cas']), 25)
        for k in ('letsencrypt', 'letsencrypt-staging', 'zerossl', 'google', 'sslcom', 'custom'):   # keys of existing accounts
            self.assertIn(k, cas['cas'])
        for k, v in hxcerts.DIRECTORIES.items():
            self.assertIn(v['group'], groups, k)
            self.assertIn(v['eab'], ('required', 'optional', 'none'), k)
            self.assertTrue(v['label'] and len(v['label'].split(' (')[0]) <= 64, k)
            if v.get('url'):
                self.assertRegex(v['url'], r'\Ahttps://[a-z0-9.-]+/', k)
                self.assertNotIn('pattern', v, k)
            else:
                example = re.sub(r'<[^>]+>', 'x', v['example'])
                self.assertEqual(hxcerts.directory_url(k, example), example, k)
        for k in ('digicert', 'sectigo', 'globalsign', 'actalis', 'telia', 'google-staging', 'sslcom-ecc'):
            self.assertEqual(cas['cas'][k]['eab'], 'required', k)

    def test_accounts_are_checked_per_ca(self):
        with self.assertRaisesRegex(hxcerts.Error, 'not a HARICA directory URL'):
            hxcerts.directory_url('harica', 'https://acme.example.com/directory')
        with self.assertRaisesRegex(hxcerts.Error, 'not a Amazon Trust Services'):
            hxcerts.directory_url('amazon', 'https://acm-acme-enroll.example.com/x/directory')
        self.assertEqual(hxcerts.directory_url('sectigo-ov', 'https://ignored.example.com'), 'https://acme.sectigo.com/v2/OV')
        with self.assertRaisesRegex(hxcerts.Error, 'Sectigo \(DV\) needs External Account Binding'):
            hxcerts.account_add({'preset': 'sectigo', 'agree': True}, 'ann')
        with self.assertRaisesRegex(hxcerts.Error, 'SSL.com needs an e-mail'):
            hxcerts.account_add({'preset': 'sslcom-ecc', 'agree': True, 'eab_kid': 'kid', 'eab_hmac': 'a' * 32}, 'ann')
        with self.assertRaisesRegex(hxcerts.Error, 'only for an ACME server of your own'):
            hxcerts.account_add({'preset': 'letsencrypt', 'agree': True, 'trust_pem': self.selfsigned()[0]}, 'ann')
        aid = hxcerts.account_add({'preset': 'digicert-eu', 'agree': True, 'eab_kid': 'kid-1', 'eab_hmac': 'a' * 32}, 'ann')
        acct = hxcerts.account(aid)
        self.assertEqual((acct['name'], acct['directory']), ('DigiCert', 'https://one.nl.digicert.com/mpki/api/v1/acme/v2/directory'))
        aid = hxcerts.account_add({'preset': 'vault', 'agree': True, 'directory': 'https://vault.example.com/v1/pki/acme/directory',
                                   'trust_pem': self.selfsigned()[0]}, 'ann')
        self.assertTrue(hxcerts.accounts()[-1]['custom_trust'])


class AdcsStore(Base):
    def test_connections_and_certificates(self):
        for bad in ({'host': 'DC01', 'config': 'no-backslash'}, {'host': 'DC01', 'config': 'ca01\\x', 'template': 'Web"Server'}, {'host': '../x', 'config': 'a\\b'}):
            with self.assertRaises(hxcerts.Error):
                hxcerts.adcs_add(bad, 'ann')
        with self.assertRaisesRegex(hxcerts.Error, 'Add a Windows Server CA first'):
            hxcerts.create({'source': 'adcs', 'name': 'Fs01', 'domains': 'fs01', 'challenge': {'adcs': 1}}, 'ann')
        aid = hxcerts.adcs_add({'host': 'dc01', 'config': FakeAdcs.CONFIG}, 'ann')
        conn, = hxcerts.adcs_list()
        self.assertEqual((conn['name'], conn['host'], conn['template'], conn['used']), ('Example Issuing CA', 'DC01', 'WebServer', 0))
        cid = hxcerts.create({'source': 'adcs', 'name': 'Fs01', 'domains': 'fs01 fs01.corp.example.com 192.0.2.7', 'challenge': {'adcs': aid}}, 'ann')
        r = hxcerts.detail(cid)
        self.assertEqual(r['challenge'], {'adcs': aid, 'template': 'WebServer'})
        self.assertTrue(r['auto_renew'])
        self.assertIn(cid, hxcerts.due_renewals())
        hxcerts.update(cid, {'challenge': {'adcs': aid, 'template': 'Machine'}}, 'ann')
        self.assertEqual(hxcerts.detail(cid)['challenge']['template'], 'Machine')
        with self.assertRaisesRegex(hxcerts.Error, 'not found'):
            hxcerts.create({'source': 'adcs', 'name': 'Two', 'domains': 'two', 'challenge': {'adcs': 99}}, 'ann')
        with self.assertRaisesRegex(hxcerts.Error, 'still use'):
            hxcerts.adcs_delete(aid, 'ann')
        self.assertEqual(hxcerts.adcs_list()[0]['used'], 1)


@unittest.skipIf(aiohttp is None or ec is None, 'aiohttp or cryptography not installed')
class AdcsRoutes(RouteHarness):
    def call(self, steps, session=None, after=None, adcs=None):
        with mock.patch.object(CM.Certs, 'device', lambda certs, host, action, operator, **a: adcs(certs, host, action, operator, **a)), \
                mock.patch.object(sys.modules[__name__], 'FakeLib', FakeWindowsLib):
            return super().call(steps, session, after)

    def test_issue_through_a_domain_joined_device(self):
        adcs = FakeAdcs(self.dir)
        res = self.call([
            ('POST', 'adcs/find', {'host': 'FS01'}),
            ('POST', 'adcs/find', {'host': 'DC01'}),
            ('POST', 'adcs/add', {'host': 'DC01', 'config': FakeAdcs.CONFIG, 'template': 'WebServer'}),
            ('POST', 'certs/create', {'source': 'adcs', 'name': 'Intranet', 'domains': 'intranet.corp.example.com intranet', 'challenge': {'adcs': 1}}),
            ('WAIT', '', None), ('GET', 'cert?id=1', None),
            ('POST', 'certs/create', {'source': 'adcs', 'name': 'Bad', 'domains': 'bad.corp.example.com', 'challenge': {'adcs': 1, 'template': 'User'}}),
            ('WAIT', '', None), ('GET', 'cert?id=2', None),
            ('POST', 'certs/revoke', {'id': 1, 'reason': 'superseded'}),
            ('GET', 'overview', None),
        ], adcs=adcs)
        (s1, linux), (s2, found), (s3, added), (s4, made), (s5, cert), (s6, _), (s7, bad), (s8, rev), (s9, ov) = res
        self.assertIn('Windows device', linux['error'])
        self.assertEqual(found['cas'][0]['config'], FakeAdcs.CONFIG)
        self.assertEqual(s3, 200, added)
        self.assertIn('template WebServer is published', added['message'])
        self.assertEqual(cert['state'], 'issued', cert)
        self.assertIn('CN=Example Issuing CA', cert['issuer'])
        self.assertEqual(cert['domains'], ['intranet.corp.example.com', 'intranet'])
        submit = next(c for c in adcs.calls if c[1] == 'adcs_submit')
        self.assertNotIn('PRIVATE KEY', json.dumps(submit))   # only the CSR goes to the device
        self.assertEqual(bad['state'], 'failed')
        self.assertIn('template is not supported', bad['message'])
        self.assertEqual(s8, 200, rev)
        self.assertTrue(rev['warning'])
        self.assertIn('Revoke serial number', rev['message'])
        self.assertEqual(ov['adcs'][0]['used'], 2)
        self.assertIn('digicert', ov['directories']['cas'])
        self.assertIn('Windows Server CA', ov['sources']['adcs'])

    def test_a_request_that_waits_for_approval(self):
        adcs = FakeAdcs(self.dir, hold=True)

        async def rounds(certs):
            self.first = await certs.round()
            self.mid = hxcerts.detail(1)
            adcs.approve()
            self.second = await certs.round()
        res = self.call([
            ('POST', 'adcs/add', {'host': 'DC01', 'config': FakeAdcs.CONFIG}),
            ('POST', 'certs/create', {'source': 'adcs', 'name': 'Approved', 'domains': 'app.corp.example.com', 'challenge': {'adcs': 1}}),
            ('WAIT', '', None), ('GET', 'cert?id=1', None),
        ], after=rounds, adcs=adcs)
        waiting = res[2][1]
        self.assertEqual(waiting['state'], 'waiting_approval', waiting)
        self.assertEqual(waiting['request_id'], 7)
        self.assertEqual(self.first['approved'], 0)
        self.assertEqual(self.mid['state'], 'waiting_approval')
        self.assertEqual(self.second['approved'], 1)
        self.assertEqual(hxcerts.detail(1)['state'], 'issued')
        self.assertEqual(hxcerts.due_renewals(), [])   # valid 20 days, renew days 30: not renewed again at once
        self.assertEqual([c[1] for c in adcs.calls].count('adcs_submit'), 1)   # one request, asked for again


# ---------------------------------------------------------------------------------------------- programs and UI
class Wiring(unittest.TestCase):
    def test_programs_take_data_only(self):
        if aiohttp is None:
            self.skipTest('aiohttp not installed')
        ps, env = CM.program('windows', {'tool': 'certs', 'action': 'deploy', 'name': "x'; Remove-Item -Recurse C:\\ #", 'pfx': 'AAAA', 'password': 'pw'})
        self.assertTrue(ps.startswith("$hxA = [Environment]::GetEnvironmentVariable('HX_TOOL_ARGS', 'Process')"))   # HX SEALED HAND-OVER 1.0
        self.assertNotIn(env['HX_TOOL_ARGS'], ps)
        for bad in ('Invoke-Expression', 'iex '):
            self.assertNotIn(bad, ps)
        lx = CM.program('linux', {'tool': 'certs', 'action': 'discover'})
        self.assertTrue(lx.startswith("exec /usr/bin/env python3 -I - <<'HXTOOLEOF'\nHX_ARGS = '"))
        self.assertNotIn('shell=True', (ROOT / 'src/remote/certificates_linux.py').read_text())
        for f in ('src/remote/certificates.py', 'src/remote/certificates_linux.py', 'src/remote/certificates_windows.ps1', 'src/common/hxcerts.py',
                  'src/common/hxacme.py', 'src/common/hxdns.py', 'src/common/hxsslscan.py', 'src/ops/web/certs.js'):
            self.assertIn('HX SSL AUTOMATION 1.0.0', (ROOT / f).read_text())

    def test_navigation_and_wiring(self):
        b = (ROOT / 'src/remote/broker.py').read_text()
        self.assertIn('certificates.routes(a,PREFIX,self,globals(),lib)', b)
        self.assertNotIn("sub.startswith('certs/api/')", b)   # roles limited to clients do not get it
        html = (ROOT / 'src/ops/web/index.html').read_text()
        nav = html[html.index('data-group="certificates"'):html.index('data-group="protection"')]
        self.assertIn('<span>Certificate Management</span>', nav)
        for page in ('certificates', 'cert-expiry', 'cert-inventory', 'cert-scans', 'cert-setup'):
            self.assertIn('data-tab="%s"' % page, nav)
            self.assertIn('<section id="%s" class="page cm-page" hidden>' % page, html)
        expiry = html[html.index('<section id="cert-expiry"'):]
        expiry = expiry[:expiry.index('</section>')]
        for part in ('id="cert-table"', 'id="cert-notes"', 'id="cert-watch"', 'id="cert-kpis"'):
            self.assertIn(part, expiry)
        compliance = html[html.index('<section id="compliance"'):]
        compliance = compliance[:compliance.index('</section>')]
        self.assertNotIn('cert-table', compliance)
        self.assertNotIn('Protection &amp; patch compliance', html)
        self.assertIn("FILES['/certs.js']", (ROOT / 'src/ops/ops4.py').read_text())
        app = (ROOT / 'src/ops/web/app.js').read_text()
        self.assertIn("fill('cert-kpis',[cards().find(isTls)])", app)
        self.assertIn("ha:['ha-resources']", app)   # the High availability page must not show under every page
        order = re.findall(r'data-group="([a-z-]+)"', html)
        self.assertEqual(order[order.index('patching') + 1:order.index('patching') + 3], ['certificates', 'protection'])
        self.assertIn("'cert-expiry'(p)", app)
        self.assertTrue(os.access(ROOT / 'packaging/bin/hxcerts', os.X_OK))
        self.assertIn('hxcerts.pair_problem', (ROOT / 'src/common/hxbackup.py').read_text())
        self.assertIn("'hyperx-rmm-certs.timer'", (ROOT / 'installer/provision.py').read_text())

    def test_every_action_has_a_device_program(self):
        if aiohttp is None:
            self.skipTest('aiohttp not installed')
        ps = (ROOT / 'src/remote/certificates_windows.ps1').read_text()
        lx = (ROOT / 'src/remote/certificates_linux.py').read_text()
        for action, (perm, platforms, secs) in CM.ACTIONS.items():
            if 'windows' in platforms:
                self.assertRegex(ps, r"\n    '%s'\s+= \{" % action)
            if 'linux' in platforms:
                self.assertIn("'%s'" % action, lx)
        html = (ROOT / 'src/ops/web/index.html').read_text()
        setup = html[html.index('<section id="cert-setup"'):]
        self.assertIn('id="cx-adcs"', setup[:setup.index('</section>')])
        self.assertIn("call('adcs/add'", (ROOT / 'src/ops/web/certs.js').read_text())

    def test_frontend_shows_text_as_text(self):
        js = (ROOT / 'src/ops/web/certs.js').read_text()
        for bad in ('innerHTML', 'insertAdjacentHTML', 'outerHTML', 'eval('):
            self.assertNotIn(bad, js)
        self.assertIn("'/updates/remote/certs/api/'", js)
        self.assertIn('data-hx-change', js)


if __name__ == '__main__':
    unittest.main()
