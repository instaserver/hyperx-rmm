"""Documentation site generator (tools/build_docs.py) and the lab-data check of its output."""
import pathlib, subprocess, sys, tempfile, unittest
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'tools'))
import build_docs


def md(text, src='docs/X.md'):
    return build_docs.render(text, src)[0]


class Markdown(unittest.TestCase):
    def test_headings_get_github_anchors_and_toc(self):
        body, title, toc = build_docs.render('# Groups & tags\n\n## Before you start\n\n## Before you start\n', 'docs/G.md')
        self.assertEqual(title, 'Groups & tags')
        self.assertIn('id="before-you-start"', body)
        self.assertIn('id="before-you-start-1"', body)
        self.assertEqual([t[1] for t in toc], ['before-you-start', 'before-you-start-1'])

    def test_inline(self):
        out = md('Open **Hosts → Proxy Hosts**, then *Edit* and `a<b>` and <https://example.com>.')
        self.assertIn('<strong>Hosts → Proxy Hosts</strong>', out)
        self.assertIn('<em>Edit</em>', out)
        self.assertIn('<code>a&lt;b&gt;</code>', out)
        self.assertIn('<a href="https://example.com" rel="noopener">https://example.com</a>', out)

    def test_placeholders_are_text_not_tags(self):
        self.assertIn('&lt;job&gt;', md('Run upgrade-<job> now.'))
        self.assertNotIn('<script', md('<script>alert(1)</script> text'))

    def test_emphasis_across_lines(self):
        self.assertIn('<strong>one\ntwo</strong>', md('**one\ntwo**'))

    def test_links_between_docs_become_pages(self):
        self.assertIn('href="install.html"', md('[i](INSTALL.md)'))
        self.assertIn('href="certificates.html#troubleshooting"', md('[c](CERTIFICATES.md#troubleshooting)'))
        self.assertIn('href="vault.html"', md('[v](docs/VAULT.md)', 'README.md'))
        self.assertIn('href="changelog.html"', md('[c](CHANGELOG.md)', 'README.md'))
        self.assertIn('href="index.html"', md('[r](../README.md)'))
        self.assertIn('href="#x"', md('[x](#x)'))

    def test_other_files_link_to_github(self):
        self.assertIn('href="https://github.com/instaserver/hyperx-rmm/blob/main/RELEASE.json"', md('[r](../RELEASE.json)'))
        self.assertIn('href="https://github.com/instaserver/hyperx-rmm/blob/main/LICENSE"', md('<a href="LICENSE">l</a>', 'README.md'))

    def test_images_and_html_blocks_point_at_site_assets(self):
        self.assertIn('src="assets/a.png"', md('![A](assets/a.png)'))
        self.assertIn('src="assets/b.png"', md('<p align="center">\n  <img src="docs/assets/b.png" alt="b">\n</p>', 'README.md'))

    def test_fenced_code_and_comments(self):
        out = md('<!-- install-command -->\n```sh\necho <x> && ls\n```\n<!-- /install-command -->')
        self.assertIn('<pre><code class="language-sh">echo &lt;x&gt; &amp;&amp; ls</code></pre>', out)
        self.assertNotIn('install-command', out)

    def test_nested_lists_with_code(self):
        out = md('1. One\n   - a\n   - b\n2. Two:\n\n   ```\n   cmd\n   ```\n\n3. Three')
        self.assertTrue(out.startswith('<ol>'))
        self.assertIn('<ul><li>a</li><li>b</li></ul>', out)
        self.assertIn('<pre><code>cmd</code></pre>', out)
        self.assertEqual(out.count('<li>'), 5)

    def test_ordered_list_start(self):
        self.assertIn('<ol start="3">', md('3. c\n4. d'))

    def test_table(self):
        out = md('| A | B |\n| --- | ---: |\n| `x\\|y` | **2** |')
        self.assertIn('<th>A</th><th style="text-align:right">B</th>', out)
        self.assertIn('<td><code>x|y</code></td>', out)
        self.assertIn('<strong>2</strong>', out)

    def test_blockquote(self):
        self.assertIn('<blockquote><p><strong>Note.</strong> read\nthis</p></blockquote>', md('> **Note.** read\n> this'))


class Site(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = pathlib.Path(tempfile.mkdtemp()) / 'site'
        cls.pages = build_docs.build(cls.out)

    def test_every_doc_has_a_page_in_the_nav(self):
        docs = sorted(p.stem.lower() + '.html' for p in (ROOT / 'docs').glob('*.md'))
        for page in docs + ['index.html', 'changelog.html', '404.html']:
            self.assertIn(page, self.pages)
        index = (self.out / 'index.html').read_text()
        for page in docs:
            self.assertIn(f'href="{page}"', index)
        self.assertTrue((self.out / '.nojekyll').exists())

    def test_local_links_resolve(self):
        import re
        for page in self.out.glob('*.html'):
            for ref in re.findall(r'(?:href|src)="([^"]+)"', page.read_text()):
                if re.match(r'^[a-z]+:|^#', ref):
                    continue
                self.assertTrue((self.out / ref.split('#')[0]).exists(), f'{page.name}: {ref}')

    def test_output_has_no_lab_data(self):
        r = subprocess.run([sys.executable, str(ROOT / 'tools' / 'check_lab_data.py'), '--dir', str(self.out)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_lab_data_check_scans_the_directory(self):
        d = pathlib.Path(tempfile.mkdtemp())
        addr = '.'.join(['10', '20', '30', '40'])   # assembled so the repository check does not flag this test
        (d / 'page.html').write_text(f'<p>server at {addr}</p>')
        r = subprocess.run([sys.executable, str(ROOT / 'tools' / 'check_lab_data.py'), '--dir', str(d)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn('private IPv4 address', r.stdout)


if __name__ == '__main__':
    unittest.main()
