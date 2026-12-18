"""Docs name pages the way the sidebar does: every "**Section › Page**" path in docs/ exists, and no old menu name
(Protection, Remote Management, All Agents) is left."""
import html, pathlib, re, unittest
from helpers import ROOT

SECTIONS = ('Workspace', 'Devices', 'Monitoring', 'Patching', 'Certificate Management', 'Security', 'Backups',
            'Virtualization', 'Automation', 'Administration', 'Integrations')
EXTRA = {('Monitoring', 'Uptime probes')}   # added to the sidebar by probes.js


def sidebar():
    src = (ROOT / 'src/ops/web/index.html').read_text()
    nav = re.sub(r'<svg.*?</svg>', '', src[src.find('<nav'):src.find('</nav>')], flags=re.S)
    pages, group = set(EXTRA), 'Workspace'
    for m in re.finditer(r'hx-group-button[^>]*>\s*<span>([^<]*)|data-tab="[^"]*"[^>]*>\s*(?:<span>)?([^<]*)', nav):
        if m[1]:
            group = html.unescape(m[1]).strip()
        elif m[2].strip():
            pages.add((group, html.unescape(m[2]).strip()))
    return pages


class DocsMenu(unittest.TestCase):
    def test_sections_match_sidebar(self):
        groups = {g for g, _ in sidebar()}
        self.assertEqual(groups, set(SECTIONS))

    def test_every_path_exists(self):
        pages = sidebar()
        path = re.compile(r'\*\*(' + '|'.join(SECTIONS) + r') ?[›→] ?([^*›→\n]+?) *(?:[›→]|\*\*)')
        bad = []
        for f in sorted((ROOT / 'docs').glob('*.md')):
            for m in path.finditer(f.read_text()):
                if (m[1], m[2]) not in pages and m[1] != 'Integrations':
                    bad.append('%s: %s › %s' % (f.name, m[1], m[2]))
        self.assertEqual(bad, [])

    def test_no_old_menu_names(self):
        old = re.compile(r'(Protection|Remote Management|All Agents) ?[›→]')
        bad = ['%s: %s' % (f.name, m[0]) for f in sorted((ROOT / 'docs').glob('*.md')) for m in old.finditer(f.read_text())]
        self.assertEqual(bad, [])


if __name__ == '__main__':
    unittest.main()
