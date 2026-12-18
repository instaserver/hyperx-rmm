"""HX ONBOARDING 1.0: the getting-started checklist's saved decisions, its role check and the console wiring."""
import json, pathlib, re, tempfile, unittest
import helpers  # noqa: F401
from helpers import ROOT

import hxonboarding, hxrbac  # noqa: E402


class Store(unittest.TestCase):
    def setUp(self):
        self.path = pathlib.Path(tempfile.mkdtemp()) / 'groups' / 'onboarding.json'

    def apply(self, action, **d):
        return hxonboarding.apply(action, d, 'ann @ Default', now=1_800_000_000, path=self.path)

    def test_missing_or_damaged_file_means_nothing_decided(self):
        self.assertEqual(hxonboarding.load(self.path), hxonboarding._empty())
        self.path.parent.mkdir(parents=True)
        self.path.write_text('{not json')
        self.assertEqual(hxonboarding.load(self.path), hxonboarding._empty())

    def test_skip_and_undo(self):
        s = self.apply('skip', step='clients')
        self.assertEqual(s['steps']['clients'], {'state': 'skipped', 'by': 'ann @ Default', 'at': 1_800_000_000})
        self.assertEqual(hxonboarding.load(self.path)['steps']['clients']['state'], 'skipped')
        self.assertEqual(oct(self.path.stat().st_mode & 0o777), oct(0o660))
        self.assertNotIn('clients', self.apply('undo', step='clients')['steps'])

    def test_required_steps_cannot_be_skipped(self):
        for step in hxonboarding.REQUIRED:
            with self.assertRaisesRegex(hxonboarding.Error, 'cannot be skipped'):
                self.apply('skip', step=step)

    def test_only_manual_steps_are_ticked_by_hand(self):
        self.assertEqual(self.apply('done', step='thresholds')['steps']['thresholds']['state'], 'done')
        with self.assertRaisesRegex(hxonboarding.Error, 'ticked when'):
            self.apply('done', step='agent')

    def test_unknown_input(self):
        with self.assertRaisesRegex(hxonboarding.Error, 'Unknown action'):
            self.apply('delete')
        with self.assertRaisesRegex(hxonboarding.Error, 'Unknown step'):
            self.apply('skip', step='../etc')

    def test_hide_show_reset(self):
        s = self.apply('hide')
        self.assertTrue(s['hidden'])
        self.assertEqual(s['hidden_by'], 'ann @ Default')
        self.assertFalse(self.apply('show')['hidden'])
        self.apply('skip', step='integrations')
        self.assertEqual(self.apply('reset'), hxonboarding._empty())

    def test_hand_edited_file_is_cleaned(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps({'hidden': 'yes', 'steps': {'agent': {'state': 'skipped'}, 'agent2': {'state': 'done'},
                                                                    'admin': {'state': 'done'}, 'clients': {'state': 'skipped', 'at': True}}}))
        s = hxonboarding.load(self.path)
        self.assertFalse(s['hidden'])
        self.assertEqual(s['steps'], {'clients': {'state': 'skipped', 'by': '', 'at': None}})


class Wiring(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(hxrbac.classify('ops', '/api/onboarding', {'action': 'skip', 'step': 'clients'}), ('settings', []))

    def test_console_routes(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("if self.path=='/api/onboarding': self.onboarding_post(actor)", ops)
        routes = ops[ops.index('CLIENT_ROUTES='):ops.index('HOST_ROUTES=')]
        self.assertNotIn('/api/onboarding', routes)   # server-wide setup: refused to roles limited to clients
        post = ops[ops.index('    def onboarding_post(self,actor):'):ops.index('    def help_screenshot(self,u):')]
        for needle in ('X-HX-Onboarding', 'HXS.OPS_URL', 'hxonboarding.apply'):
            self.assertIn(needle, post)
        self.assertIn("elif u.path=='/api/onboarding':", ops)

    def test_page_and_navigation(self):
        html = (ROOT / 'src/ops/web/index.html').read_text()
        nav = html[html.index('id="hx-sidebar"'):html.index('</nav>')]
        # right under Dashboard while the guide is open
        self.assertRegex(nav, r'<span>Dashboard</span></a><a href="#onboarding" data-tab="onboarding">')
        self.assertEqual(html.count('data-tab="onboarding"'), 1)
        page = re.search(r'<section id="onboarding" class="page" hidden>.*?</section>', html).group(0)
        self.assertEqual(page.count('class="pagehead"'), 1)   # one header card per page
        for needle in ('id="ob-root"', 'id="ob-live"'):
            self.assertIn(needle, page)
        self.assertIn('id="hx-start"', html)
        js = (ROOT / 'src/ops/web/start.js').read_text()
        self.assertNotIn('innerHTML', js)
        self.assertNotIn('localStorage', js)   # the decisions are the server's, not one browser's
        for needle in ('/api/onboarding', 'X-HX-Onboarding', 'data-group="admin"', 'hx-no-agents'):
            self.assertIn(needle, js)
        for step in hxonboarding.STEPS:
            self.assertIn("id:'%s'" % step, js)
        css = (ROOT / 'src/ops/web/start.css').read_text()
        self.assertIn('body.hx-client-limited a[data-tab=onboarding]', css)


if __name__ == '__main__':
    unittest.main()
