"""Device documentation: notes, runbooks, links and attachments (src/common/hxdocs.py) and their dashboard wiring."""
import contextlib, io, pathlib, tempfile, unittest
from helpers import ROOT
import hxdocs

ME = 'admin @ 192.0.2.10'


class Store(unittest.TestCase):
    def setUp(self):
        hxdocs.DB = pathlib.Path(tempfile.mkdtemp()) / 'docs.sqlite3'

    def save(self, **d):
        return hxdocs.apply('entry_save', {'host': 'FS01', **d}, ME)['id']

    def test_empty_store_reads_without_a_file(self):
        d = hxdocs.device('FS01')
        self.assertEqual((d['entries'], d['attachments']), ([], []))
        self.assertFalse(hxdocs.DB.exists())

    def test_note_runbook_link(self):
        n = self.save(kind='note', title='Site  contact', body='Rack 4\r\nCall the  office first\n')
        r = self.save(kind='runbook', title='Restart backups', steps=['Stop the job', '', 'Start the service\nand check the log'])
        self.save(kind='link', title='Console', url='https://fs01-idrac.example.com/', body='iDRAC')
        d = hxdocs.device('FS01')
        byid = {e['id']: e for e in d['entries']}
        self.assertEqual(byid[n]['title'], 'Site contact')
        self.assertEqual(byid[n]['body'], 'Rack 4\nCall the  office first')
        self.assertEqual(byid[r]['steps'], ['Stop the job', 'Start the service\nand check the log'])
        self.assertEqual([e['kind'] for e in d['entries'] if e['kind'] == 'link'], ['link'])
        self.assertEqual(hxdocs.device('DC01')['entries'], [])          # per device
        self.assertEqual(hxdocs.counts(), {'FS01': 3})

    def test_edit_pin_delete(self):
        n = self.save(kind='note', title='A', body='x')
        self.save(kind='note', title='B', body='y')
        hxdocs.apply('entry_save', {'host': 'FS01', 'id': n, 'title': 'A2', 'body': 'z', 'pinned': True}, 'other @ 192.0.2.11')
        e = hxdocs.device('FS01')['entries'][0]                           # pinned first
        self.assertEqual((e['title'], e['body'], e['pinned'], e['updated_by'], e['created_by']), ('A2', 'z', True, 'other @ 192.0.2.11', ME))
        with self.assertRaises(hxdocs.Error):                              # an id from another device
            hxdocs.apply('entry_delete', {'host': 'DC01', 'id': n}, ME)
        hxdocs.apply('entry_delete', {'host': 'FS01', 'id': n}, ME)
        self.assertEqual([e['title'] for e in hxdocs.device('FS01')['entries']], ['B'])

    def test_refuses_bad_input(self):
        for d in ({'kind': 'note', 'title': '', 'body': 'x'}, {'kind': 'note', 'title': 'x', 'body': '  '},
                  {'kind': 'note', 'title': 'x', 'body': 'bell\x07'}, {'kind': 'html', 'title': 'x'},
                  {'kind': 'runbook', 'title': 'x', 'steps': []}, {'kind': 'runbook', 'title': 'x', 'steps': 'one'},
                  {'kind': 'link', 'title': 'x', 'url': 'javascript:alert(1)'}, {'kind': 'link', 'title': 'x', 'url': 'ftp://example.com/'},
                  {'kind': 'link', 'title': 'x', 'url': 'https://user:pw@example.com/'}, {'kind': 'link', 'title': 'x', 'url': 'https://exa mple.com/'}):
            with self.assertRaises(hxdocs.Error, msg=d):
                self.save(**d)
        for h in ('fs01', '../x', '', None):
            with self.assertRaises(hxdocs.Error):
                hxdocs.apply('entry_save', {'host': h, 'kind': 'note', 'title': 'x', 'body': 'y'}, ME)
        with self.assertRaises(hxdocs.Error):
            hxdocs.apply('nope', {'host': 'FS01'}, ME)

    def test_attachments(self):
        aid = hxdocs.upload('FS01', 'C:\\exports\\switch config.txt', b'hostname sw1\n', ME, 'Core switch')
        a = hxdocs.device('FS01')['attachments'][0]
        self.assertEqual((a['name'], a['size'], a['note']), ('switch config.txt', 13, 'Core switch'))
        self.assertNotIn('data', a)
        self.assertEqual(hxdocs.attachment('FS01', aid), ('switch config.txt', b'hostname sw1\n'))
        with self.assertRaises(hxdocs.Error):
            hxdocs.attachment('DC01', aid)
        for name, data in (('a.txt', b''), ('..', b'x'), ('a?.txt', b'x'), ('big.bin', b'x' * (hxdocs.MAX_FILE + 1))):
            with self.assertRaises(hxdocs.Error):
                hxdocs.upload('FS01', name, data, ME)
        hxdocs.apply('attachment_delete', {'host': 'FS01', 'id': aid}, ME)
        self.assertEqual(hxdocs.device('FS01')['attachments'], [])

    def test_forget_device(self):
        self.save(kind='note', title='A', body='x')
        hxdocs.upload('FS01', 'a.txt', b'x', ME)
        hxdocs.apply('device_forget', {'host': 'FS01'}, ME)
        self.assertEqual(hxdocs.counts(), {})

    def test_cli(self):
        self.save(kind='note', title='Site contact', body='x')
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(hxdocs.main(['list', 'fs01']), 0)
            self.assertEqual(hxdocs.main(['hosts']), 0)
            self.assertEqual(hxdocs.main([]), 2)
        self.assertIn('Site contact', out.getvalue())


class Wiring(unittest.TestCase):
    def test_dashboard_serves_and_loads_the_files(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        index = (ROOT / 'src/ops/web/index.html').read_text()
        for f in ('docs.js', 'docs.css'):
            self.assertIn("FILES['/%s']" % f, ops)
            self.assertTrue((ROOT / 'src/ops/web' / f).is_file())
            self.assertIn('/%s?v=' % f, index)
        self.assertIn('data-hd-tab="docs"', index)
        self.assertIn('data-hd-panel="docs"', index)

    def test_changes_only_by_administrators(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        post = ops[ops.index('    def handle_post(self):'):ops.index('    def do_GET(self):')]
        self.assertLess(post.index('ops_read_only(actor)'), post.index("'/api/docs'"))
        self.assertIn("X-HX-Docs", ops)

    def test_attachments_are_downloaded_not_shown(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        f = ops[ops.index('    def docs_file(self,u):'):ops.index('    def send_response(self,code')]
        for needle in ("'application/octet-stream'", "attachment; filename=", "sandbox", "nosniff"):
            self.assertIn(needle, f)
        js = (ROOT / 'src/ops/web/docs.js').read_text()
        self.assertNotIn('innerHTML', js)

    def test_dashboard_may_write_the_store(self):
        unit = (ROOT / 'packaging/systemd/hyperx-rmm-ops.service').read_text()
        self.assertIn('hxops-docs', unit)
        self.assertIn('ReadWritePaths=/var/lib/hyperx-rmm/docs', unit)
        import provision
        self.assertIn('hxops-docs', provision.GROUPS)
        self.assertEqual(provision.DIRS[provision.VAR / 'docs'], ('root', 'hxops-docs', 0o2770))


if __name__ == '__main__':
    unittest.main()
