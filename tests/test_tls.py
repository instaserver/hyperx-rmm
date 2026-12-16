"""Certificate pinning: the installer's self-signed certificate, and following changes made in Nginx Proxy Manager."""
import http.server, os, pathlib, ssl, subprocess, sys, tempfile, threading, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'src' / 'common'))
import hxtls


def make_cert(d, name, host='rmm.example.com'):
    k, c = pathlib.Path(d, name + '.key'), pathlib.Path(d, name + '.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=' + host,
                    '-addext', 'subjectAltName=DNS:' + host, '-keyout', str(k), '-out', str(c)], check=True,
                   capture_output=True)
    return c, k


class Serve:
    """A local HTTPS server standing in for Nginx Proxy Manager."""

    def __init__(self, cert, key):
        self.srv = http.server.HTTPServer(('127.0.0.1', 0), http.server.SimpleHTTPRequestHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Pinning(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = hxtls.DIR, hxtls.RECORD
        hxtls.DIR = pathlib.Path(self.tmp.name, 'tls')
        hxtls.RECORD = hxtls.DIR / 'server.json'

    def tearDown(self):
        hxtls.DIR, hxtls.RECORD = self.old
        self.tmp.cleanup()

    def refresh(self, cert, key):
        s = Serve(cert, key)
        try:
            real = hxtls.served
            hxtls.served = lambda host: real(host, port=s.port)
            return hxtls.refresh('rmm.example.com')
        finally:
            hxtls.served = real
            s.close()

    def test_save_load_and_context(self):
        c, k = make_cert(self.tmp.name, 'a')
        r = hxtls.save(c.read_bytes())
        self.assertEqual(len(r['sha256']), 64)
        self.assertEqual(oct(os.stat(hxtls.RECORD).st_mode & 0o777), '0o644')
        self.assertEqual(hxtls.load()['sha256'], r['sha256'])
        s = Serve(c, k)
        try:
            import socket
            with socket.create_connection(('127.0.0.1', s.port)) as so, \
                    hxtls.context().wrap_socket(so, server_hostname='rmm.example.com') as t:
                self.assertTrue(t.version())
        finally:
            s.close()
        hxtls.clear()
        self.assertIsNone(hxtls.load())

    def test_follows_a_new_certificate(self):
        a = make_cert(self.tmp.name, 'a')
        b = make_cert(self.tmp.name, 'b')
        self.assertEqual(self.refresh(*a), 'pinned')
        first = hxtls.load()['sha256']
        self.assertEqual(self.refresh(*a), 'unchanged')
        self.assertEqual(self.refresh(*b), 'changed')
        self.assertNotEqual(hxtls.load()['sha256'], first)


if __name__ == '__main__':
    unittest.main()
