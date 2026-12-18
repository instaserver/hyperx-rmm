"""UI rule: every page gets one header card only. A page (section.page in the dashboard) has exactly one header
(.pagehead, .sn-head or .hd-hero) or is empty and given one by its script, and nothing below it repeats the title."""
import html.parser, pathlib, re, unittest
from helpers import ROOT

WEB = ROOT / 'src/ops/web'
HEADS = {'pagehead', 'sn-head', 'hd-hero'}
VOID = {'br', 'img', 'input', 'meta', 'link', 'hr', 'source', 'wbr', 'col', 'area', 'base', 'embed', 'param', 'track'}
SCRIPTED = {'probes.js': {'probes'}, 'pxsetup.js': {'proxmox-setup', 'int-proxmox'}}   # scripts that draw a page's header


class Pages(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.depth, self.page, self.cap, self.pages = 0, None, None, {}

    def handle_starttag(self, tag, attrs):
        if tag in VOID:
            return
        a = dict(attrs)
        cls = set((a.get('class') or '').split())
        self.depth += 1
        if tag == 'section' and 'page' in cls and self.page is None:
            self.page, self.top = a.get('id'), self.depth
            self.pages[self.page] = {'heads': 0, 'h1': [], 'h2': [], 'children': 0}
        elif self.page:
            p = self.pages[self.page]
            if self.depth == self.top + 1:
                p['children'] += 1
            p['heads'] += bool(cls & HEADS)
            if tag in ('h1', 'h2'):
                self.cap = [tag, '']

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if self.cap and tag == self.cap[0]:
            self.pages[self.page][tag].append(' '.join(self.cap[1].split()).lower()); self.cap = None
        if self.page and self.depth == self.top and tag == 'section':
            self.page = None
        self.depth -= 1

    def handle_data(self, d):
        if self.cap:
            self.cap[1] += d


def pages():
    p = Pages()
    p.feed((WEB / 'index.html').read_text())
    return p.pages


class OneHeader(unittest.TestCase):
    def test_every_page_has_one_header(self):
        found = pages()
        self.assertGreater(len(found), 50)
        scripted = set().union(*SCRIPTED.values())
        for pid, p in found.items():
            with self.subTest(page=pid):
                if pid in scripted:
                    self.assertEqual((p['heads'], p['children']), (0, 0), 'drawn by its script: keep the section empty')
                else:
                    self.assertEqual(p['heads'], 1)
                    self.assertLessEqual(len(p['h1']), 1)

    def test_nothing_repeats_the_title(self):
        for pid, p in pages().items():
            with self.subTest(page=pid):
                self.assertFalse(set(p['h1']) & set(p['h2']), 'a heading below the header repeats the page title')

    def test_only_known_scripts_draw_a_header(self):
        for f in sorted(WEB.glob('*.js')):
            src = f.read_text()
            draws = re.search(r"""\(\s*'div'\s*,\s*(?:\{\s*class\s*:\s*)?'(?:pagehead|sn-head|hd-hero)\b""", src)
            with self.subTest(script=f.name):
                if draws:
                    self.assertIn(f.name, SCRIPTED, 'a script adds a header card: list its page in SCRIPTED and keep it empty')

    def test_scripted_pages_exist_once(self):
        found = pages()
        self.assertIn('probes', SCRIPTED['probes.js'])
        self.assertIn("sec.id='probes'", (WEB / 'probes.js').read_text())
        for pid in SCRIPTED['pxsetup.js']:
            self.assertIn(pid, found)


if __name__ == '__main__':
    unittest.main()
