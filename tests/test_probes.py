"""Uptime probes (hxprobes): settings validation, the probe runners against local servers, and certificate rules."""
import http.server, json, pathlib, shutil, socket, ssl, subprocess, sys, tempfile, threading, time, types, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'src' / 'common'))
import hxprobes as P


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/slow':
            time.sleep(0.3)
        body = b'<html>status: OK</html>'
        self.send_response({'/missing': 404, '/moved': 302}.get(self.path, 200))
        if self.path == '/moved':
            self.send_header('Location', '/')
        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


class Quiet(http.server.ThreadingHTTPServer):
    def handle_error(self, *a):
        pass   # certificate probes hang up after the handshake


def serve(tls=None):
    srv = Quiet(('127.0.0.1', 0), Page)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(*tls)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def probe(**kw):
    return P.normalize_probe(dict(name='Test', **kw))


class Settings(unittest.TestCase):
    def test_defaults_and_kinds(self):
        p = probe(kind='http', target='https://intranet.example.com/health')
        self.assertEqual((p['interval'], p['timeout'], p['severity'], p['expect'], p['verify_tls'], p['enabled']), (1, 10, 'critical', '200-399', True, True))
        self.assertRegex(p['id'], r'^[0-9a-f]{8}$')
        self.assertEqual(probe(kind='tcp', target='Mail.Example.com.', port=25)['target'], 'mail.example.com')
        self.assertEqual(probe(kind='cert', target='192.0.2.10')['port'], 443)
        self.assertIsNone(probe(kind='ping', target='2001:db8::1', port=80)['port'])

    def test_refused(self):
        bad = [dict(kind='http', target='ftp://example.com/'), dict(kind='http', target='https://user:pw@example.com/'),
               dict(kind='http', target='https://example.com/', expect='abc'), dict(kind='http', target='https://example.com/', expect='300-200'),
               dict(kind='tcp', target='example.com'), dict(kind='tcp', target='bad host', port=22), dict(kind='tcp', target='example.com', port=70000),
               dict(kind='ping', target='example.com', interval=2), dict(kind='ping', target='example.com', timeout=60),
               dict(kind='cert', target='example.com', cert_warning_days=5, cert_critical_days=9),
               dict(kind='http', target='http://example.com/', cert_warning_days=5), dict(kind='cert', target='example.com', slow_ms=100),
               dict(kind='smtp', target='example.com'), dict(kind='ping', target='1.2.3'),
               dict(kind='dns', target='192.0.2.1'), dict(kind='dns', target='example.com', answer='not-an-ip'),
               dict(kind='dns', target='example.com', answer=','.join('192.0.2.%d' % i for i in range(9)))]
        for b in bad:
            with self.assertRaises(P.Invalid, msg=b):
                probe(**b)
        with self.assertRaises(P.Invalid):
            P.normalize_probe(dict(kind='ping', target='example.com', name=''))

    def test_apply_and_load(self):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d, 'probes.json')
            self.assertEqual(P.load(f)['probes'], [])
            cfg = P.apply({'action': 'save', 'probe': {'name': 'Switch', 'kind': 'ping', 'target': '192.0.2.1'}}, f)
            pid = cfg['probes'][0]['id']
            cfg = P.apply({'action': 'save', 'probe': {'id': pid, 'name': 'Core switch', 'kind': 'ping', 'target': '192.0.2.1', 'interval': 5}}, f)
            self.assertEqual([(x['id'], x['name'], x['interval']) for x in P.load(f)['probes']], [(pid, 'Core switch', 5)])
            with self.assertRaises(P.Invalid):
                P.apply({'action': 'save', 'probe': {'id': 'deadbeef', 'name': 'X', 'kind': 'ping', 'target': '192.0.2.1'}}, f)
            self.assertEqual(oct(f.stat().st_mode & 0o777), '0o644')
            P.apply({'action': 'delete', 'id': pid}, f)
            self.assertEqual(P.load(f)['probes'], [])
            f.write_text('{broken')
            self.assertIn('error', P.load(f))
            with self.assertRaises(P.Invalid):
                P.apply({'action': 'delete', 'id': pid}, f)

    def test_due(self):
        p = probe(kind='ping', target='192.0.2.1', interval=60)
        self.assertTrue(P.due(p, None, 1000))
        last = {'level': 'healthy', 'checked': 1000}
        self.assertFalse(P.due(p, last, 1000 + 1800))
        self.assertTrue(P.due(p, last, 1000 + 3600))
        self.assertTrue(P.due(p, last, 1100, confirming=True))
        self.assertTrue(P.due(p, {'level': 'critical', 'checked': 1000}, 1100))
        self.assertFalse(P.due(dict(p, enabled=False), None, 1000))

    def test_cert_rules(self):
        sys.modules.pop('hxalerts', None)
        self.assertEqual(P.cert_rules({}), (30, 7))
        self.assertEqual(P.cert_rules({'cert_warning_days': 60, 'cert_critical_days': 10}), (60, 10))
        fake = types.ModuleType('hxalerts')
        fake.load = lambda: {'rules': {'cert.expiring': {'severity': 'warning', 'value': 21}, 'cert.expiring_soon': {'severity': 'off', 'value': 3}}}
        sys.modules['hxalerts'] = fake
        try:
            self.assertEqual(P.cert_rules({}), (21, None))
        finally:
            sys.modules.pop('hxalerts', None)


@unittest.skipUnless(shutil.which('openssl'), 'openssl not installed')
class DnsProbe(unittest.TestCase):
    """HX PROBES 1.1: a name looked up with the server's resolver, optionally to the addresses it must return."""
    def addr(self, *ips):
        return lambda name: [(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 0)) for ip in ips]

    def test_settings(self):
        p = probe(kind='dns', target='Intranet.Example.com', answer='192.0.2.10 , 2001:db8::10')
        self.assertEqual((p['target'], p['port'], p['answer']), ('intranet.example.com', None, '192.0.2.10,2001:db8::10'))
        self.assertEqual(probe(kind='http', target='https://example.com/', answer='192.0.2.1')['answer'], '')

    def test_runs(self):
        p = probe(kind='dns', target='intranet.example.com', answer='192.0.2.10')
        r = P.run_dns(p, 0, resolve=self.addr('192.0.2.10', '192.0.2.11', '2001:db8::10'))
        self.assertEqual((r['level'], r['up']), ('healthy', True))
        self.assertEqual(r['status'], 'Resolves to 192.0.2.10, 192.0.2.11, 2001:db8::10')
        r = P.run_dns(p, 0, resolve=self.addr('192.0.2.99'))
        self.assertEqual((r['level'], r['up'], r['status']), ('critical', False, 'Resolves to 192.0.2.99, not 192.0.2.10'))

        def gone(name):
            raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')
        r = P.run_dns(p, 0, resolve=gone)
        self.assertEqual((r['up'], r['status']), (False, 'The name does not exist'))

    def test_slow_resolver_times_out(self):
        p = probe(kind='dns', target='intranet.example.com', timeout=1)
        r = P.run_dns(p, 0, resolve=lambda name: time.sleep(3) or [])
        self.assertEqual((r['up'], r['status']), (False, 'No answer from the DNS server within 1 s'))

    def test_run_dispatches(self):
        self.assertIs(P.RUNNERS['dns'], P.run_dns)
        self.assertIn("dns:'DNS name'", (pathlib.Path(__file__).resolve().parent.parent / 'src/ops/web/probes.js').read_text())


class Runners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        k, c = pathlib.Path(cls.tmp.name, 'k.pem'), pathlib.Path(cls.tmp.name, 'c.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '20', '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-keyout', str(k), '-out', str(c)], check=True, capture_output=True)
        cls.cert = c
        cls.http, cls.https = serve(), serve((str(c), str(k)))
        cls.hp, cls.sp = cls.http.server_address[1], cls.https.server_address[1]

    @classmethod
    def tearDownClass(cls):
        for s in (cls.http, cls.https):
            s.shutdown(); s.server_close()
        cls.tmp.cleanup()

    def run_probe(self, **kw):
        return P.run(probe(timeout=3, **kw))

    def test_not_after(self):
        der = ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        days = (P.not_after(der) - time.time()) / 86400
        self.assertTrue(19 < days <= 20.01, days)

    def test_http(self):
        r = self.run_probe(kind='http', target='http://127.0.0.1:%d/' % self.hp, keyword='status: OK')
        self.assertEqual((r['level'], r['up'], r['code'], r['status']), ('healthy', True, 200, 'HTTP 200'))
        r = self.run_probe(kind='http', target='http://127.0.0.1:%d/missing' % self.hp, severity='warning')
        self.assertEqual((r['level'], r['up']), ('warning', False)); self.assertIn('HTTP 404', r['status'])
        r = self.run_probe(kind='http', target='http://127.0.0.1:%d/moved' % self.hp)
        self.assertEqual((r['level'], r['code']), ('healthy', 302))
        r = self.run_probe(kind='http', target='http://127.0.0.1:%d/moved' % self.hp, expect='200')
        self.assertEqual(r['level'], 'critical')
        r = self.run_probe(kind='http', target='http://127.0.0.1:%d/' % self.hp, keyword='absent')
        self.assertEqual((r['level'], r['up'], r['status']), ('critical', False, 'HTTP 200, keyword not found'))
        r = self.run_probe(kind='http', target='http://127.0.0.1:%d/slow' % self.hp, slow_ms=50)
        self.assertEqual((r['level'], r['up']), ('warning', True)); self.assertIn('slow', r['status'])

    def test_https(self):
        r = self.run_probe(kind='http', target='https://localhost:%d/' % self.sp)
        self.assertEqual((r['level'], r['up']), ('critical', False)); self.assertIn('not trusted', r['status'])
        self.assertTrue(18 <= r['cert_days'] <= 20)
        r = self.run_probe(kind='http', target='https://localhost:%d/' % self.sp, verify_tls=False)
        self.assertEqual((r['level'], r['up'], r['code']), ('warning', True, 200)); self.assertIn('Certificate expires in', r['status'])
        r = self.run_probe(kind='http', target='https://localhost:%d/' % self.sp, verify_tls=False, cert_warning_days=10, cert_critical_days=5)
        self.assertEqual(r['level'], 'healthy')

    def test_cert(self):
        r = self.run_probe(kind='cert', target='127.0.0.1', port=self.sp, verify_tls=False)
        self.assertEqual((r['level'], r['up']), ('warning', True)); self.assertTrue(18 <= r['cert_days'] <= 20)
        r = self.run_probe(kind='cert', target='127.0.0.1', port=self.sp, verify_tls=False, cert_warning_days=30, cert_critical_days=25)
        self.assertEqual(r['level'], 'critical')
        r = self.run_probe(kind='cert', target='127.0.0.1', port=self.hp, verify_tls=False)
        self.assertEqual((r['level'], r['up']), ('critical', False))

    def test_tcp(self):
        r = self.run_probe(kind='tcp', target='127.0.0.1', port=self.hp)
        self.assertEqual((r['level'], r['up']), ('healthy', True))
        s = socket.socket(); s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]; s.close()
        r = self.run_probe(kind='tcp', target='127.0.0.1', port=port)
        self.assertEqual((r['level'], r['up']), ('critical', False)); self.assertIn('refused', r['status'])

    def test_ping(self):
        r = self.run_probe(kind='ping', target='127.0.0.1')
        if r['level'] == 'unknown':
            self.skipTest('ICMP sockets not allowed here: ' + r['status'])
        self.assertEqual((r['level'], r['up'], r['loss']), ('healthy', True, 0))

    def test_never_raises(self):
        r = P.run(dict(probe(kind='ping', target='192.0.2.1'), kind='nope'))
        self.assertEqual((r['level'], r['up']), ('unknown', None))


if __name__ == '__main__':
    unittest.main()
