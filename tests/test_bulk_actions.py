"""HX BULK ACTIONS 1.0: Devices › All devices selection, tags and groups for many devices, the Script Library
hand-over and the CSV export."""
import json, re, shutil, subprocess, unittest
from helpers import ROOT

WEB = ROOT / 'src/ops/web'


class Wiring(unittest.TestCase):
    def test_served_and_loaded(self):
        index = (WEB / 'index.html').read_text(); ops = (ROOT / 'src/ops/ops4.py').read_text()
        for f in ('bulk.js', 'bulk.css'):
            self.assertIn('/' + f + '?v=', index)
            self.assertIn("FILES['/%s']=('%s'" % (f, f), ops)
        self.assertLess(index.index('/fleet.js?'), index.index('/bulk.js?'))

    def test_changes_go_through_the_groups_api_only(self):
        src = (WEB / 'bulk.js').read_text()
        self.assertEqual(sorted(set(re.findall(r"fetch\('([^']+)'", src))), ['/api/groups'])
        self.assertIn("action:'tag_add'", src); self.assertIn("action:'group_add'", src)
        for b in ('Add tag…', 'Add to group…', 'Run a script…'):   # hidden from Read-only users like other change controls
            self.assertRegex(src, re.escape("btn('%s'" % b) + r"[^\n]*'data-hx-change':true")

    def test_script_library_takes_the_selection_once(self):
        src = (ROOT / 'src/remote/scripts.js').read_text()
        self.assertIn("sessionStorage.getItem('hx-bulk-hosts')", src)
        self.assertIn("sessionStorage.removeItem('hx-bulk-hosts')", src)
        self.assertIn('.slice(0,100)', src)

    @unittest.skipUnless(shutil.which('node'), 'node not installed')
    def test_csv_cells_are_safe(self):
        js = ("global.window={};global.document={readyState:'complete',getElementById:()=>null};"
              "require(%s);const c=window.hxBulk.csvCell;"
              "console.log(JSON.stringify(['FS01','=cmd|x','a,b','say \"hi\"','+1','  two  words '].map(c)));") % json.dumps(str(WEB / 'bulk.js'))
        out = subprocess.run(['node', '-e', js], capture_output=True, text=True, timeout=30)
        self.assertEqual(json.loads(out.stdout), ['FS01', "'=cmd|x", '"a,b"', '"say ""hi"""', "'+1", 'two words'], out.stderr)


    def test_patch_handover(self):
        bulk = (WEB / 'bulk.js').read_text()
        patches = (WEB.parent.parent / 'command' / 'patches.js').read_text()
        self.assertIn("sessionStorage.setItem('hx-bulk-patch'", bulk)
        self.assertIn("location.hash='#patches'", bulk)
        self.assertIn("sessionStorage.getItem('hx-bulk-patch'", patches)
        self.assertIn("sessionStorage.removeItem('hx-bulk-patch')", patches)   # taken once
        self.assertIn('Date.now()-d.at<600000', patches)                        # and only for ten minutes
        # It only selects: scanning or installing still needs the buttons (and the install dialog) in Patch management.
        hand = patches[patches.index('function handoff()'):patches.index('async function load()')]
        self.assertNotIn('act(', hand)


if __name__ == '__main__':
    unittest.main()
