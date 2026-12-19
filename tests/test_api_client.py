"""tools/hxrmm_api.py: the small read-only client for the REST API."""
import io, json, sys, unittest, urllib.parse
from unittest import mock
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'tools'))
import hxrmm_api as C  # noqa: E402


class Fake:
    def __init__(self, total):
        self.total, self.seen = total, []

    def __call__(self, req, timeout, context):
        u = urllib.parse.urlsplit(req.full_url); q = dict(urllib.parse.parse_qsl(u.query))
        self.seen.append((u.path, q, req.get_header('Authorization')))
        off, lim = int(q.get('offset', 0)), int(q.get('limit', 500))
        items = [{'name': 'WS%03d' % i} for i in range(off, min(off + lim, self.total))]
        return io.BytesIO(json.dumps({'total': self.total, 'offset': off, 'limit': lim, 'items': items}).encode())


class Client(unittest.TestCase):
    def test_pages_through_a_list(self):
        f = Fake(7)
        with mock.patch.object(C.urllib.request, 'urlopen', f):
            names = [d['name'] for d in C.Client('https://ops.example.com/', 'hxr_x').each('devices', page=3, level=None)]
        self.assertEqual(names, ['WS%03d' % i for i in range(7)])
        self.assertEqual([q['offset'] for _, q, _ in f.seen], ['0', '3', '6'])
        self.assertEqual(f.seen[0][0], '/api/v1/devices')
        self.assertEqual(f.seen[0][2], 'Bearer hxr_x')

    def test_https_only(self):
        with self.assertRaises(C.Error):
            C.Client('http://ops.example.com', 'hxr_x')

    def test_only_reads(self):
        src = (ROOT / 'tools/hxrmm_api.py').read_text()
        self.assertNotIn("method='POST'", src)
        self.assertNotIn('data=', src)
