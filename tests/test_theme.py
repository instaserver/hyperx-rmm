"""Light theme: the generated stylesheets are current, every console page loads the theme, and the color mapping
keeps text readable (tools/build_theme.py, src/identity/theme.js, src/ops/web/theme.css)."""
import re, sys, unittest
import helpers

sys.path.insert(0, str(helpers.ROOT / 'tools'))
import build_theme as T  # noqa: E402


def lum(c):
    def f(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = c[:3]
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def contrast(a, b):
    la, lb = lum(a), lum(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


class Theme(unittest.TestCase):
    def test_generated_files_are_current(self):
        self.assertEqual(T.build(check=True), [], 'run python3 tools/build_theme.py')

    def test_every_console_page_loads_the_theme(self):
        for page in T.PAGES:
            text = page.read_text()
            self.assertIn('<script src="/auth/theme.js?v=', text, page)
            # Before any stylesheet, so the first paint already has the right theme.
            self.assertLess(text.index('/auth/theme.js'), text.index('rel="stylesheet"'), page)
            self.assertEqual(len(re.findall(r'href="/auth/theme/[\w-]+\.css\?v=\w+"', text)), 1, page)

    def test_identity_serves_the_theme(self):
        src = (helpers.ROOT / 'src/identity/identity.py').read_text()
        self.assertIn("'theme.js'", src)
        self.assertIn("PREFIX+'theme/{name}'", src)

    def test_text_stays_readable(self):
        bg = T.light(T.parse('#07121f'))
        for text, least in (('#e4eef6', 7), ('#91a8bb', 4.5), ('#56d9ef', 4.5), ('#4ade80', 4.5), ('#fb7185', 4.5)):
            self.assertGreaterEqual(contrast(T.light(T.parse(text)), bg), least, text)
        self.assertGreater(lum(bg), 0.9)

    def test_shadows_stay_dark(self):
        self.assertEqual(T.convert('0 5px 20px #0003', 'box-shadow'), '0 5px 20px #1e293b17')

    def test_rules_are_scoped(self):
        out = T.rules(':root{--bg:#07121f;--gap:4px}.a,.b:hover{color:#e4eef6;padding:4px}@media (max-width:9px){.c{border:0}}'
                      '@keyframes k{from{color:red}}', [])
        self.assertEqual(out[0], ':root[data-theme=light]{--bg:#fafcff}')
        self.assertTrue(out[1].startswith(':root[data-theme=light] .a,:root[data-theme=light] .b:hover{color:#'))
        self.assertNotIn('padding', out[1])
        self.assertEqual(out[2], '@media (max-width:9px){:root[data-theme=light] .c{border:0}}')
        self.assertEqual(len(out), 3)

    def test_hand_made_rules_come_last(self):
        kept = []
        out = T.rules('.a{color:#fff}:root[data-theme=light] .a{color:#123456}', kept)
        self.assertEqual(kept, [':root[data-theme=light] .a{color:#123456}'])
        self.assertEqual(len(out), 1)


if __name__ == '__main__':
    unittest.main()
