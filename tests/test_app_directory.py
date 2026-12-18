"""RMM 1.0: the Application directory editor (hxappdir and its Integrations API route), the icon library, the
Integrations menu and the product logos."""
import json, os, pathlib, re, stat, tempfile, types, unittest
from unittest import mock
import helpers

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
import hxappdir as AD  # noqa: E402
import integrations as INT  # noqa: E402

ROOT = helpers.ROOT
WEB = ROOT / 'src' / 'ops' / 'web'


class Links(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        for k, v in dict(DIR=self.dir, PATH=self.dir / 'app-directory.json', LEGACY=self.dir / 'native-integrations.json').items():
            p = mock.patch.object(AD, k, v); p.start(); self.addCleanup(p.stop)

    def test_standard_urls_are_accepted(self):
        ok = {'https://pve1.example.com:8006/': 'https://pve1.example.com:8006/',
              'http://192.0.2.40:8123': 'http://192.0.2.40:8123',
              'HTTPS://NAS.Example.com:5001/webman/index.cgi?launchApp=SYNO.SDS.App#top': 'https://nas.example.com:5001/webman/index.cgi?launchApp=SYNO.SDS.App#top',
              'grafana.example.com/d/abc?orgId=1&refresh=30s': 'https://grafana.example.com/d/abc?orgId=1&refresh=30s',
              'http://[2001:db8::1]:8080/': 'http://[2001:db8::1]:8080/'}
        for raw, want in ok.items():
            with self.subTest(raw=raw): self.assertEqual(AD.clean_href(raw), want)

    def test_unsafe_or_broken_urls_are_refused(self):
        for bad in ('', 'javascript:alert(1)', 'data:text/html,x', 'file:///etc/passwd', 'ftp://files.example.com', 'https://user:pw@nas.example.com',
                    'https://user@nas.example.com', 'https://a b.example.com', 'https://example.com\\x', 'https://example.com:99999', 'https://', 'x' * 501):
            with self.subTest(bad=bad), self.assertRaises(AD.Invalid): AD.clean_href(bad)

    def test_link_fields(self):
        x = AD.clean_link({'name': '  Proxmox   VE ', 'href': 'https://pve1.example.com:8006', 'icon': 'proxmox'})
        self.assertEqual(x, {'name': 'Proxmox VE', 'href': 'https://pve1.example.com:8006', 'group': 'Applications', 'description': '', 'icon': 'proxmox'})
        for bad in ({'name': '', 'href': 'https://a.example.com'}, {'name': 'A', 'href': 'https://a.example.com', 'icon': '../x'},
                    {'name': 'A' * 81, 'href': 'https://a.example.com'}, {'name': 'A\x07B', 'href': 'https://a.example.com'}, 'x'):
            with self.subTest(bad=bad), self.assertRaises(AD.Invalid): AD.clean_link(bad)
        with self.assertRaises(AD.Invalid): AD.clean([{'name': 'A', 'href': 'https://a.example.com'}] * (AD.MAX_LINKS + 1))

    def test_legacy_list_until_the_first_save_then_private_file(self):
        AD.LEGACY.write_text(json.dumps({'schema': 1, 'links': [{'name': 'Wiki', 'href': 'https://wiki.example.com/?page=Main', 'group': 'Docs'},
                                                                 {'name': 'Bad', 'href': 'javascript:alert(1)'}]}))
        d = AD.load(); self.assertFalse(d['saved']); self.assertEqual([x['name'] for x in d['links']], ['Wiki'])
        out = AD.save([{'name': 'NAS', 'href': 'https://nas.example.com:5001', 'icon': 'synology', 'group': 'Storage'}], 'admin @ 192.0.2.10')
        self.assertTrue(out['saved']); self.assertEqual(stat.S_IMODE(AD.PATH.stat().st_mode), 0o600)
        self.assertEqual(AD.links(), [{'name': 'NAS', 'href': 'https://nas.example.com:5001', 'group': 'Storage', 'description': '', 'icon': 'synology'}])
        self.assertEqual(AD.save([], 'admin')['links'], []); self.assertEqual(AD.links(), [])  # an empty directory stays empty

    def test_web_route(self):
        C = types.SimpleNamespace(PREFIX='/updates/command/', HOST='ops.example.com', APP=pathlib.Path('.'), registered=lambda: {})
        logged = []
        h = types.SimpleNamespace(headers={'X-HX-Integrations': '1'}, out=None)
        h.reply = lambda code, body, *a: setattr(h, 'out', (code, body))
        INT.web(h, False, '/updates/command/integrations/api/apps', {'user': 'admin'}, C, None, None, None)
        self.assertEqual(h.out, (200, {'links': [], 'saved': False, 'updated': None, 'updated_by': None}))
        body = {'links': [{'name': 'Grafana', 'href': 'https://grafana.example.com/?orgId=1', 'icon': 'grafana'}]}
        limits = []
        h.data = lambda limit=8192: (limits.append(limit), body)[1]
        h.headers = {'X-HX-Integrations': '1', 'Origin': 'https://evil.example.com'}
        with self.assertRaisesRegex(ValueError, 'origin'): INT.web(h, True, '/updates/command/integrations/api/apps/save', {'user': 'admin'}, C, None, None, logged.append)
        h.headers = {'X-HX-Integrations': '1', 'Origin': 'https://ops.example.com', 'X-HX-Client': '192.0.2.10'}
        INT.web(h, True, '/updates/command/integrations/api/apps/save', {'user': 'admin'}, C, None, None, lambda who, m: logged.append((who, m)))
        self.assertEqual(h.out[0], 200); self.assertEqual(AD.links()[0]['href'], 'https://grafana.example.com/?orgId=1')
        self.assertGreater(limits[-1], 8192, 'a directory of 300 links needs a larger body than other requests')
        self.assertEqual(logged, [('admin @ 192.0.2.10', 'Application directory saved: 1 applications')])
        body['links'] = [{'name': 'Leak', 'href': 'https://user:pw@nas.example.com'}]
        INT.web(h, True, '/updates/command/integrations/api/apps/save', {'user': 'admin'}, C, None, None, lambda *a: None)
        self.assertEqual(h.out[0], 400); self.assertIn('password', h.out[1]['error']); self.assertEqual(len(AD.links()), 1)


class Web(unittest.TestCase):
    def test_icon_library(self):
        js = (WEB / 'hx-icons.js').read_text()
        icons = [json.loads(line.rstrip(',')) for line in js.splitlines() if line.startswith('{')]
        self.assertGreaterEqual(len(icons), 100)
        slugs = [x['s'] for x in icons]; self.assertEqual(len(slugs), len(set(slugs)))
        for x in icons:
            self.assertTrue(AD.ICON.fullmatch(x['s']), x['s']); self.assertRegex(x['h'], r'\A[0-9A-F]{6}\Z')
            self.assertRegex(x['p'], r'\A[0-9A-Za-z.,\- ]+\Z')
        for want in ('proxmox', 'portainer', 'docker', 'synology', 'truenas', 'homeassistant', 'plex', 'jellyfin', 'nextcloud', 'pihole', 'grafana'):
            self.assertIn(want, slugs)
        brand = (WEB / 'hx-brand.js').read_text()
        for want in ('proxmox', 'portainer', 'docker', 'synology'): self.assertIn('"%s":' % want, brand)

    def test_scripts_build_with_the_dom_only(self):
        for f in ('appdir.js', 'hx-brand.js', 'pxsetup.js'):
            js = (WEB / f).read_text()
            with self.subTest(f=f):
                self.assertNotIn('innerHTML', js); self.assertNotIn('eval(', js); self.assertNotRegex(js, r"fetch\('https?:")

    def test_ops_serves_the_new_files(self):
        ops = (ROOT / 'src' / 'ops' / 'ops4.py').read_text()
        for f in ('hx-brand.js', 'hx-brand.css', 'hx-icons.js', 'appdir.js', 'appdir.css'):
            self.assertIn(f"'{f}'", ops); self.assertTrue((WEB / f).is_file())

    def test_integrations_menu_below_administration(self):
        # HX RMM LAYOUT 2.0: Administration lists one Integrations entry (the catalog); each integration's own page stays
        # reachable (breadcrumb, quick search, links from the catalog) through a hidden Integrations group.
        html = (WEB / 'index.html').read_text()
        groups = re.findall(r'data-group="([a-z-]+)"', html)
        self.assertEqual(groups[groups.index('admin') + 1], 'integrations')
        admin = re.search(r'id="hx-group-admin">(.*?)</div></div></div>', html)[1]
        self.assertIn('data-tab="integrations"', admin); self.assertNotIn('data-tab="int-proxmox"', admin)
        self.assertIn('<div class="hx-nav-group" data-group="integrations" hidden>', html)
        integ = re.search(r'id="hx-group-integrations">(.*?)</div></div></div>', html)[1]
        for tab in ('proxmox-setup', 'int-proxmox', 'int-portainer', 'int-docker', 'int-synology', 'int-mirror'):
            self.assertIn(f'data-tab="{tab}"', integ); self.assertIn(f'<section id="{tab}"', html)
        for only in ('portainer', 'docker', 'synology', 'mirror'):
            self.assertIn(f'?only={only}"', html); self.assertIn(f'id="card-{only}"', (ROOT / 'src/command/integrations.html').read_text())

    def test_filters_never_show_a_whole_page(self):
        # The card filters (app.js groups({...})) show and hide blocks inside one page by id. An id that is a page
        # section would be unhidden on every page (it happened to #ha when the HA table was renamed ha-resources).
        html = (WEB / 'index.html').read_text(); js = (WEB / 'app.js').read_text()
        pages = {re.search(r'\bid="([^"]+)"', t)[1] for t in re.findall(r'<section\b[^>]*>', html) if re.search(r'\bid="', t)}
        ids = {i for m in re.findall(r'groups\(\{(.*?)\},', js) for i in re.findall(r"'([a-z0-9-]+)'", m)} - {'backup-tasks'}
        self.assertIn('ha-resources', ids)
        for i in ids:
            if f'id="{i}"' in html: self.assertNotIn(i, pages, f'{i} is a whole page')

    def test_layout_every_page_reachable_once(self):
        html = (WEB / 'index.html').read_text()
        nav = html[html.index('<nav class="tabs hx-sidebar"'):html.index('</nav>')]
        tabs = re.findall(r'data-tab="([^"]+)"', nav)
        self.assertEqual(len(tabs), len(set(tabs)), 'a page is listed twice in the sidebar')
        sections = {re.search(r'\bid="([^"]+)"', t)[1] for t in re.findall(r'<section\b[^>]*>', html)
                    if re.search(r'\bclass="(?:[^"]* )?page[ "]', t)}
        for t in tabs:
            self.assertIn(t, sections | {'agents-windows', 'agents-linux', 'notifications'})
        for s in sections - {'device'}:
            self.assertIn(s, tabs, f'page #{s} has no sidebar entry and could not be opened')
        for f in ('layout.js', 'layout.css'):
            self.assertIn(f"'/{f}'", (ROOT / 'src' / 'ops' / 'ops4.py').read_text()); self.assertIn(f'/{f}?v=', html)

    def test_device_hub_tabs(self):
        html = (WEB / 'index.html').read_text(); js = (WEB / 'devicehub.js').read_text()
        for t in ('software', 'patches', 'security', 'activity'):
            self.assertIn(f'data-hd-tab="{t}"', html); self.assertIn(f'<div data-hd-panel="{t}" hidden><div id="hdx-{t}">', html)
        self.assertIn("'/devicehub.js'", (ROOT / 'src' / 'ops' / 'ops4.py').read_text()); self.assertIn('/devicehub.js?v=', html)
        # read-only: it only reads, renders text (never HTML) and talks to this server
        self.assertNotIn("method:'POST'", js); self.assertNotIn('innerHTML', js); self.assertNotIn('eval(', js)
        self.assertFalse(re.search(r"fetch\('https?:", js + (WEB / 'layout.js').read_text()))

    def test_alerts_and_dashboard(self):
        html = (WEB / 'index.html').read_text(); ops = (ROOT / 'src' / 'ops' / 'ops4.py').read_text()
        self.assertIn('<a href="#alerts" data-tab="alerts">', html); self.assertIn('<section id="alerts" class="page" hidden>', html)
        self.assertIn('data-hd-tab="alerts"', html); self.assertIn('<div id="hdx-policy" hidden>', html)
        for f in ('alertcenter.js', 'dashboard.js'):
            self.assertIn(f"'/{f}'", ops); self.assertIn(f'/{f}?v=', html)
            js = (WEB / f).read_text(); self.assertNotIn('innerHTML', js); self.assertNotIn('eval(', js)
        ac = (WEB / 'alertcenter.js').read_text()
        # acknowledge goes only to the incidents API, with its request guard; Read-only users get no button
        self.assertEqual(ac.count("method:'POST'"), 1); self.assertIn("'X-HX-Incidents':'1'", ac); self.assertIn('hxReadOnly', ac)
        self.assertIn('window.hxDashboard(fr)', (WEB / 'app.js').read_text())

if __name__ == '__main__':
    unittest.main()
