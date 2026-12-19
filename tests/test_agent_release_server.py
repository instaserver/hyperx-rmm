"""The agent download service behind Nginx Proxy Manager answers every route with a complete HTTP response."""
import http.client, importlib.util, ipaddress, json, pathlib, tempfile, threading, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location('agent_release_server', ROOT / 'src/agent-release/server.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Responses(unittest.TestCase):
    def setUp(self):
        self.S = load()
        self.tmp = tempfile.TemporaryDirectory()
        d = pathlib.Path(self.tmp.name)
        (d / 'rel' / 'current').mkdir(parents=True)
        (d / 'secret').mkdir()
        (d / 'secret' / 'deployment.enabled').write_text('')
        self.files = {'release.json': json.dumps({'linux': '2.0.0'}).encode(), 'Install-HXAgent.sh': b'#!/bin/sh\necho hi\n',
                      'HX-Agent.msi': b'MSI' * 100}
        for name, data in self.files.items():
            (d / 'rel' / 'current' / name).write_bytes(data)
        self.S.ROOT, self.S.SECRET = d / 'rel', d / 'secret'
        self.srv = self.S.Server(('127.0.0.1', 0), self.S.Handler)
        self.srv.proxy = ipaddress.ip_address('127.0.0.1')
        self.srv.networks = [ipaddress.ip_network('192.0.2.0/24')]
        self.srv.excluded = set()
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def get(self, path, method='GET'):
        # As Nginx Proxy Manager sends it (agent-release.conf.tmpl): HTTP/1.1 and both client headers.
        c = http.client.HTTPConnection('127.0.0.1', self.srv.server_address[1], timeout=5)
        c.request(method, path, headers={'X-HX-Client': '192.0.2.7', 'X-HX-Transport': '192.0.2.7'})
        r = c.getresponse()
        body = r.read()
        c.close()
        return r, body

    def test_every_file_route_has_status_headers_and_length(self):
        for path, name in (('/agents/stable/release.json', 'release.json'), ('/deploy/linux', 'Install-HXAgent.sh'),
                           ('/deploy/windows.msi', 'HX-Agent.msi')):
            r, body = self.get(path)
            self.assertEqual(r.status, 200, path)
            self.assertEqual(body, self.files[name], path)
            self.assertEqual(r.getheader('Content-Length'), str(len(self.files[name])), path)
            self.assertEqual(r.getheader('X-Content-Type-Options'), 'nosniff', path)
        self.assertEqual(self.get('/agents/stable/release.json')[0].getheader('Content-Type'), 'application/json')
        self.assertEqual(self.get('/deploy/windows.msi')[0].getheader('Content-Disposition'), 'attachment; filename="HX-Agent.msi"')

    def test_head_and_refusals(self):
        r, body = self.get('/deploy/linux', 'HEAD')
        self.assertEqual((r.status, body), (200, b''))
        self.assertEqual(self.get('/nope')[0].status, 404)
        (self.S.SECRET / 'deployment.enabled').unlink()
        self.assertEqual(self.get('/deploy/linux')[0].status, 403)
        self.assertEqual(self.get('/agents/stable/release.json')[0].status, 200)


if __name__ == '__main__':
    unittest.main()
