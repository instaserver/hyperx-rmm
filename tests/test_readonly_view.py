"""Static checks for the Read-only view: every console page loads /auth/readonly.js, and every control that
readonly.css hides or readonly.js locks still exists under that name (a renamed button would show up again)."""
import re, unittest
import helpers

ROOT = helpers.ROOT
CSS = (ROOT / 'src/identity/readonly.css').read_text()
JS = (ROOT / 'src/identity/readonly.js').read_text()
# Console page -> the files that make up that console.
PAGES = {
    'ops': ['src/ops/web/index.html', 'src/ops/web/app.js', 'src/ops/web/appdir.js', 'src/ops/web/proxmox.js',
            'src/ops/web/pxsetup.js', 'src/ops/web/start.js', 'src/ops/web/networks.js', 'src/ops/web/notify.js', 'src/ops/web/backups.js'],
    'command': ['src/command/index.html', 'src/command/app.js'],
    'integrations': ['src/command/integrations.html', 'src/command/integrations.js', 'src/command/integrations-storage.js'],
    'maintenance': ['src/command/maintenance.html', 'src/command/maintenance.js'],
    'patches': ['src/command/patches.html', 'src/command/patches.js'],
    'scripts': ['src/remote/scripts.html', 'src/remote/scripts.js'],
    'updates': ['src/update-center/index.html', 'src/update-center/app.js'],
    'remote-session': ['src/remote/desktop.html', 'src/remote/terminal.html'],
}
TAG = re.compile(r'<script src="/auth/readonly\.js\?v=[\w.-]+" data-app="([\w-]+)"></script></head>')


def app_text(app):
    return '\n'.join((ROOT / f).read_text() for f in PAGES[app])


def css_ids(app):
    """Every #id named in the rules for one console."""
    ids = set()
    for rule in re.findall(r'html\.hx-readonly\[data-hx-app="%s"\][^{]*\{' % re.escape(app), CSS, flags=re.S):
        ids.update(re.findall(r'#([A-Za-z][\w-]*)', re.sub(r'/\*.*?\*/', '', rule, flags=re.S)))
    return ids


class ReadOnlyView(unittest.TestCase):
    def test_pages_load_the_script(self):
        for app, files in PAGES.items():
            for f in files:
                if f.endswith('.html'):
                    self.assertEqual(TAG.findall((ROOT / f).read_text()), [app], f)

    def test_identity_serves_the_files(self):
        src = (ROOT / 'src/identity/identity.py').read_text()
        for name in ('readonly.js', 'readonly.css'):
            self.assertIn(repr(name), src)

    def test_every_console_has_rules(self):
        for app in PAGES:
            self.assertIn('[data-hx-app="%s"]' % app, CSS, app)

    def test_hidden_controls_exist(self):
        for app in PAGES:
            text = app_text(app)
            for i in css_ids(app):
                self.assertRegex(text, r"""(id=["']?|id\s*=\s*['"]|getElementById\(['"]|\$\(['"]|id:\s*['"])%s\b""" % re.escape(i),
                                 f'{app}: #{i} is hidden for Read-only users but no longer exists')

    def test_locked_fields_exist(self):
        lock = re.search(r'const LOCK = \{(.*?)\}\[app\]', JS, flags=re.S).group(1)
        for app, sel in re.findall(r"([\w-]+): '([^']*)'", lock):
            self.assertIn(app, PAGES)
            text = app_text(app)
            for i in re.findall(r'#([A-Za-z][\w-]*)', sel):
                self.assertRegex(text, r"""(id=["']?|id:\s*['"])%s\b""" % re.escape(i), f'{app}: #{i}')

    def test_markers_in_scripts(self):
        # Buttons made by script that carry the marker; losing it would show them to Read-only users again.
        self.assertIn("b.dataset.hxChange=''", (ROOT / 'src/ops/web/app.js').read_text())
        self.assertEqual((ROOT / 'src/ops/web/vuln.js').read_text().count("b.dataset.hxChange=''"), 2)
        self.assertIn("...ch(snapBtn,bkBtn,vfBtn,allBtn", (ROOT / 'src/ops/web/proxmox.js').read_text())
        self.assertIn("mode==='manage'&&!window.hxReadOnly?.()", (ROOT / 'src/ops/web/pxsetup.js').read_text())


if __name__ == '__main__':
    unittest.main()
