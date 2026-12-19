"""HX FIND 1.0: every setting in the search index points at a page that exists, and the search finds it."""
import json, re, shutil, subprocess, unittest
from helpers import ROOT

WEB = ROOT / 'src/ops/web'
RUN = r"""
const vm=require('vm'),fs=require('fs');const ctx={window:{},document:{readyState:'complete',getElementById:()=>null}};
vm.createContext(ctx);vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),ctx);const F=ctx.window.hxFind;
const items=F.SETTINGS.map(([label,hash,words])=>({label,hash,words,where:'',setting:true}));
const q=s=>F.search(s,items).map(x=>x.label);
console.log(JSON.stringify({settings:F.SETTINGS,webhook:q('webhook'),tfa:q('2fa'),none:q('zzzq'),two:q('quiet time')}));
"""


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class Find(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out = subprocess.run(['node', '-e', RUN, str(WEB / 'find.js')], capture_output=True, text=True, check=True).stdout
        cls.r = json.loads(out)

    def test_every_setting_points_at_a_page(self):
        tabs = set(re.findall(r'data-tab="([a-z0-9-]+)"', (WEB / 'index.html').read_text())) | {'probes'}
        for label, page, words in self.r['settings']:
            with self.subTest(setting=label):
                self.assertIn(page, tabs)
                self.assertTrue(words.strip())

    def test_search(self):
        self.assertEqual(self.r['webhook'][0], 'Webhooks')
        self.assertIn('Users, two-factor and roles', self.r['tfa'])
        self.assertEqual(self.r['none'], [])
        self.assertEqual(self.r['two'], ['Severity routing and quiet hours'])   # every word must match

    def test_served_and_in_the_quick_search(self):
        self.assertIn("FILES['/find.js']", (ROOT / 'src/ops/ops4.py').read_text())
        self.assertIn('/find.js?v=', (WEB / 'index.html').read_text())
        self.assertIn('...settings()', (WEB / 'layout.js').read_text())
