#!/usr/bin/env python3
"""Build the HX RMM documentation site (static HTML) from README.md, CHANGELOG.md and docs/*.md.

Python standard library only. The GitHub Pages workflow (.github/workflows/docs.yml) runs it and publishes the result;
run it locally with:

    python3 tools/build_docs.py _site          # then open _site/index.html
    python3 tools/check_lab_data.py --dir _site

Pages
  index.html       README.md (the project overview and install command)
  changelog.html   CHANGELOG.md
  <name>.html      docs/<NAME>.md, lower-cased (docs/INSTALL.md -> install.html)
  assets/          docs/assets/

Links between Markdown files become links between pages; links to other repository files go to GitHub.
The Markdown dialect is the subset the documentation uses: headings, paragraphs, fenced and indented code, nested
lists, tables, block quotes, rules, raw HTML blocks, and inline code, emphasis, links, images and autolinks.
"""
import html, pathlib, posixpath, re, shutil, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO_URL = 'https://github.com/instaserver/hyperx-rmm'
BLOB_URL = REPO_URL + '/blob/main/'
SITE_NAME = 'HX RMM'

# Sidebar sections. A doc not named here lands in "More", so a new doc never goes missing from the site.
SECTIONS = [
    ('Get started', ['INSTALL', 'CERTIFICATES', 'TESTING-VM', 'RELEASES', 'LICENSING', 'ARCHITECTURE', 'HIGH-AVAILABILITY']),
    ('Devices', ['MASS-DEPLOYMENT', 'MACOS', 'GROUPS', 'CLIENTS', 'PSA', 'PORTAL', 'IT-DOCS', 'DEVICE-DOCS', 'HELP', 'LIFECYCLE', 'REMOTE-ACCESS', 'NETWORK-DEVICES', 'NETWORK-DISCOVERY', 'UPTIME-PROBES', 'WARNINGS']),
    ('Patching & software', ['PATCHING-ACTIONS', 'SOFTWARE', 'APP-UPDATES', 'APP-DIRECTORY', 'VULNERABILITIES', 'CONFIG-CHECKS']),
    ('Security & access', ['ROLES', 'DIRECTORY', 'VAULT', 'AUDIT', 'POSTURE', 'ENDPOINT-SECURITY', 'COMPLIANCE']),
    ('Automation & alerts', ['SCRIPTS', 'AUTOMATION', 'POLICIES', 'SMART-ALERTING', 'NOTIFICATIONS', 'REPORTS', 'API']),
    ('Integrations', ['INTEGRATIONS', 'APPLIANCES', 'VMWARE', 'HYPERV', 'CLOUDFLARE-TUNNEL', 'PROXMOX', 'ENTERPRISE-INTEGRATIONS', 'M365', 'BACKUP', 'FILE-BACKUP', 'IMAGE-BACKUP']),
    ('Project', ['ROADMAP', 'CHANGELOG']),
]


# ---------------------------------------------------------------- pages and links

def page_name(src):
    """Repository path of a Markdown file -> page file name, or None when it is not part of the site."""
    src = posixpath.normpath(src)
    if src == 'README.md':
        return 'index.html'
    if src == 'CHANGELOG.md':
        return 'changelog.html'
    m = re.fullmatch(r'docs/([A-Za-z0-9_-]+)\.md', src)
    return m.group(1).lower() + '.html' if m else None


def fix_url(url, src_dir):
    """Rewrite a URL found in the Markdown file in src_dir (repository-relative directory) for the site."""
    if not url or url.startswith(('#', 'mailto:')) or re.match(r'^[a-z][a-z0-9+.-]*:', url, re.I):
        return url
    path, _, frag = url.partition('#')
    target = posixpath.normpath(posixpath.join(src_dir, path)) if path else ''
    if target.startswith('../'):
        return url
    page = page_name(target) if target.endswith('.md') else None
    if page:
        return page + ('#' + frag if frag else '')
    if target.startswith('docs/assets/'):
        return target[len('docs/'):] + ('#' + frag if frag else '')
    return BLOB_URL + target + ('#' + frag if frag else '')


# ---------------------------------------------------------------- Markdown

FENCE = re.compile(r'^( {0,3})(`{3,}|~{3,})\s*([^`\s]*)')
HEADING = re.compile(r'^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$')
RULE = re.compile(r'^ {0,3}([-*_])(?:\s*\1){2,}\s*$')
LIST_ITEM = re.compile(r'^( *)([-*+]|\d{1,9}[.)])( +|$)')
TABLE_SEP = re.compile(r'^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$')
BLOCK_TAGS = ('address|article|aside|blockquote|center|details|dialog|div|dl|fieldset|figcaption|figure|footer|form|h[1-6]'
              '|header|hr|main|nav|ol|p|picture|pre|section|summary|table|tbody|td|tfoot|th|thead|tr|ul')
HTML_BLOCK = re.compile(r'^ {0,3}</?(?:' + BLOCK_TAGS + r')(?:[\s/>]|$)', re.I)
INLINE_TAG = re.compile(r'</?(?:a|img|br|kbd|sub|sup|b|i|em|strong|span|small)(?:\s[^<>]*)?/?>', re.I)
URL_ATTR = re.compile(r'\b(src|href)="([^"]*)"')


def slugify(text, seen):
    """GitHub-style heading anchor, unique within the page."""
    s = re.sub(r'<[^>]+>', '', text)
    s = html.unescape(s).strip().lower()
    s = re.sub(r'[^\w\- ]', '', s).replace(' ', '-')
    base, n = s or 'section', 0
    s = base
    while s in seen:
        n += 1
        s = f'{base}-{n}'
    seen.add(s)
    return s


class Renderer:
    def __init__(self, src):
        self.src_dir = posixpath.dirname(src)
        self.seen = set()
        self.toc = []        # (level, id, text) for h2 and h3
        self.title = None

    # ---- inline

    def inline(self, text):
        stash = []

        def keep(s):
            stash.append(s)
            return f'\x00{len(stash) - 1}\x00'

        def code(m):
            return keep('<code>' + html.escape(m.group(2).strip() if m.group(2).strip() else m.group(2)) + '</code>')

        text = re.sub(r'(`+)(.+?)\1', code, text)
        text = re.sub(r'<!--.*?-->', '', text)
        # Inline HTML the docs may use (<a>, <img>, <br>, <kbd>, <sub> ...) passes through, with its links fixed;
        # anything else that looks like a tag (such as a <placeholder>) is shown as text.
        text = INLINE_TAG.sub(lambda m: keep(self.html_block(m.group(0))), text)
        text = re.sub(r'<(https?://[^>\s]+)>', lambda m: keep(self.a(m.group(1), html.escape(m.group(1)))), text)
        text = html.escape(text, quote=False)

        def image(m):
            alt, url = m.group(1), html.unescape(m.group(2))
            return keep(f'<img src="{html.escape(fix_url(url, self.src_dir))}" alt="{html.escape(html.unescape(alt))}" loading="lazy">')

        text = re.sub(r'!\[([^\]]*)\]\(\s*([^)\s]+)(?:\s+"[^"]*")?\s*\)', image, text)

        def link(m):
            label, url = m.group(1), html.unescape(m.group(2))
            return keep(self.a(url, self.emphasis(label)))

        text = re.sub(r'\[((?:[^\[\]]|\x00\d+\x00)+)\]\(\s*([^)\s]+)(?:\s+"[^"]*")?\s*\)', link, text)
        text = self.emphasis(text)
        while '\x00' in text:
            text = re.sub(r'\x00(\d+)\x00', lambda m: stash[int(m.group(1))], text)
        return text

    def a(self, url, label):
        url = fix_url(url, self.src_dir)
        ext = ' rel="noopener"' if url.startswith(('http://', 'https://')) else ''
        return f'<a href="{html.escape(url)}"{ext}>{label}</a>'

    @staticmethod
    def emphasis(text):
        text = re.sub(r'\*\*(?=\S)(.+?)(?<=\S)\*\*', r'<strong>\1</strong>', text, flags=re.S)
        text = re.sub(r'(?<![\w_])__(?=\S)(.+?)(?<=\S)__(?![\w_])', r'<strong>\1</strong>', text, flags=re.S)
        text = re.sub(r'(?<![\w*])\*(?=[^\s*])(.+?)(?<=[^\s*])\*(?![\w*])', r'<em>\1</em>', text, flags=re.S)
        text = re.sub(r'(?<![\w_])_(?=[^\s_])(.+?)(?<=[^\s_])_(?![\w_])', r'<em>\1</em>', text, flags=re.S)
        text = re.sub(r'~~(?=\S)(.+?)(?<=\S)~~', r'<del>\1</del>', text, flags=re.S)
        return text

    # ---- blocks

    def html_block(self, text):
        return URL_ATTR.sub(lambda m: f'{m.group(1)}="{html.escape(fix_url(html.unescape(m.group(2)), self.src_dir))}"', text)

    def starts_block(self, line):
        return bool(FENCE.match(line) or HEADING.match(line) or RULE.match(line) or line.lstrip().startswith('>')
                    or LIST_ITEM.match(line) and LIST_ITEM.match(line).group(3) or HTML_BLOCK.match(line)
                    or line.lstrip().startswith('<!--'))

    def blocks(self, lines, tight=False):
        out, i, n = [], 0, len(lines)
        while i < n:
            line = lines[i]
            if not line.strip():
                i += 1
                continue
            m = FENCE.match(line)
            if m:
                indent, fence, lang = len(m.group(1)), m.group(2), m.group(3)
                body, i = [], i + 1
                while i < n and not re.match(r'^ {0,3}' + re.escape(fence[0]) + '{' + str(len(fence)) + r',}\s*$', lines[i]):
                    body.append(re.sub('^ {0,%d}' % indent, '', lines[i]))
                    i += 1
                i += 1
                cls = f' class="language-{html.escape(lang)}"' if lang else ''
                out.append(f'<pre><code{cls}>{html.escape(chr(10).join(body))}</code></pre>')
                continue
            if line.startswith('    ') and not tight:
                body = []
                while i < n and (lines[i].startswith('    ') or not lines[i].strip()):
                    body.append(lines[i][4:])
                    i += 1
                while body and not body[-1].strip():
                    body.pop()
                out.append(f'<pre><code>{html.escape(chr(10).join(body))}</code></pre>')
                continue
            m = HEADING.match(line)
            if m:
                level, inner = len(m.group(1)), self.inline(m.group(2))
                hid = slugify(inner, self.seen)
                if level == 1 and self.title is None:
                    self.title = html.unescape(re.sub(r'<[^>]+>', '', inner))
                if level in (2, 3):
                    self.toc.append((level, hid, html.unescape(re.sub(r'<[^>]+>', '', inner))))
                out.append(f'<h{level} id="{hid}">{inner}<a class="anchor" href="#{hid}" aria-label="Link to this section">#</a></h{level}>')
                i += 1
                continue
            if RULE.match(line):
                out.append('<hr>')
                i += 1
                continue
            if line.lstrip().startswith('<!--'):
                while i < n and '-->' not in lines[i]:
                    i += 1
                i += 1
                continue
            if HTML_BLOCK.match(line):
                body = []
                while i < n and lines[i].strip():
                    body.append(lines[i])
                    i += 1
                out.append(self.html_block('\n'.join(body)))
                continue
            if line.lstrip().startswith('>'):
                body = []
                while i < n and lines[i].strip() and (lines[i].lstrip().startswith('>') or not self.starts_block(lines[i])):
                    body.append(re.sub(r'^\s*> ?', '', lines[i]))
                    i += 1
                out.append('<blockquote>' + self.blocks(body) + '</blockquote>')
                continue
            if '|' in line and i + 1 < n and TABLE_SEP.match(lines[i + 1]) and '-' in lines[i + 1]:
                i = self.table(lines, i, out)
                continue
            m = LIST_ITEM.match(line)
            if m and m.group(3):
                i = self.list(lines, i, out)
                continue
            body = []
            while i < n and lines[i].strip() and (not body or not self.starts_block(lines[i])) \
                    and not ('|' in lines[i] and i + 1 < n and TABLE_SEP.match(lines[i + 1]) and '-' in lines[i + 1]):
                body.append(lines[i].strip())
                i += 1
            text = self.inline('\n'.join(body))
            text = re.sub(r'(?: {2,}|\\)\n', '<br>\n', text)
            out.append(text if tight else f'<p>{text}</p>')
        return '\n'.join(out)

    def table(self, lines, i, out):
        def cells(row):
            row = row.strip()
            if row.startswith('|'):
                row = row[1:]
            if row.endswith('|') and not row.endswith('\\|'):
                row = row[:-1]
            return [c.strip().replace('\\|', '|') for c in re.split(r'(?<!\\)\|', row)]

        head, aligns = cells(lines[i]), []
        for c in cells(lines[i + 1]):
            aligns.append('center' if c.startswith(':') and c.endswith(':') else 'right' if c.endswith(':') else 'left' if c.startswith(':') else '')
        i += 2
        rows = []
        while i < len(lines) and lines[i].strip() and '|' in lines[i]:
            rows.append(cells(lines[i]))
            i += 1

        def tr(cols, tag):
            cols = (cols + [''] * len(head))[:len(head)]
            return '<tr>' + ''.join(
                f'<{tag}{" style=" + chr(34) + "text-align:" + a + chr(34) if a else ""}>{self.inline(c)}</{tag}>'
                for c, a in zip(cols, aligns + [''] * len(head))) + '</tr>'

        thead = '' if not any(head) else '<thead>' + tr(head, 'th') + '</thead>'
        out.append('<div class="table"><table>' + thead + '<tbody>' + ''.join(tr(r, 'td') for r in rows) + '</tbody></table></div>')
        return i

    def list(self, lines, i, out):
        first = LIST_ITEM.match(lines[i])
        base = len(first.group(1))
        ordered = first.group(2)[0].isdigit()
        items, loose, n = [], False, len(lines)
        while i < n:
            m = LIST_ITEM.match(lines[i])
            if not m or not m.group(3) or len(m.group(1)) != base or m.group(2)[0].isdigit() != ordered:
                break
            width = len(m.group(1)) + len(m.group(2)) + len(m.group(3))
            if len(m.group(3)) > 4:
                width = len(m.group(1)) + len(m.group(2)) + 1
            body = [lines[i][width:]]
            i += 1
            while i < n:
                line = lines[i]
                if not line.strip():
                    j = i
                    while j < n and not lines[j].strip():
                        j += 1
                    if j < n and len(lines[j]) - len(lines[j].lstrip()) >= width:
                        body.extend([''] * (j - i))
                        i = j
                        loose = True
                        continue
                    break
                ind = len(line) - len(line.lstrip())
                if ind >= width:
                    body.append(line[width:])
                elif LIST_ITEM.match(line) and LIST_ITEM.match(line).group(3) or self.starts_block(line) \
                        or not body[-1].strip():
                    break
                else:
                    body.append(line.strip())   # lazy continuation of the paragraph
                i += 1
            items.append(body)
            if i < n and not lines[i].strip():
                j = i
                while j < n and not lines[j].strip():
                    j += 1
                m2 = LIST_ITEM.match(lines[j]) if j < n else None
                if m2 and m2.group(3) and len(m2.group(1)) == base and m2.group(2)[0].isdigit() == ordered:
                    loose, i = True, j
        start = ''
        if ordered:
            num = int(first.group(2)[:-1])
            start = f' start="{num}"' if num != 1 else ''
        tag = 'ol' if ordered else 'ul'
        out.append(f'<{tag}{start}>' + ''.join('<li>' + self.blocks(b, tight=not loose) + '</li>' for b in items) + f'</{tag}>')
        return i


def render(text, src):
    r = Renderer(src)
    body = r.blocks(text.replace('\r\n', '\n').replace('\t', '    ').split('\n'))
    return body, r.title, r.toc


# ---------------------------------------------------------------- site

def collect():
    """[(source path, page name)] for every page, README first."""
    pages = [('README.md', 'index.html')]
    if (ROOT / 'CHANGELOG.md').is_file():
        pages.append(('CHANGELOG.md', 'changelog.html'))
    for p in sorted((ROOT / 'docs').glob('*.md')):
        pages.append(('docs/' + p.name, page_name('docs/' + p.name)))
    return pages


def nav(titles, current):
    known = {d for _, docs in SECTIONS for d in docs}
    sections = [(name, [d for d in docs if d in titles]) for name, docs in SECTIONS]
    sections.append(('More', sorted(d for d in titles if d not in known and d != 'README')))
    out = [f'<a class="nav-home{" active" if current == "README" else ""}" href="index.html">Overview</a>']
    for name, docs in sections:
        if not docs:
            continue
        out.append(f'<div class="nav-section"><div class="nav-title">{html.escape(name)}</div>')
        for d in docs:
            page, title = titles[d]
            cls = ' class="active"' if d == current else ''
            out.append(f'<a{cls} href="{page}">{html.escape(title)}</a>')
        out.append('</div>')
    return '\n'.join(out)


def toc_html(toc):
    if len(toc) < 2:
        return ''
    items = ''.join(f'<a class="toc-{lvl}" href="#{hid}">{html.escape(text)}</a>' for lvl, hid, text in toc)
    return f'<aside class="toc"><div class="toc-title">On this page</div>{items}</aside>'


def key(src):
    return 'README' if src == 'README.md' else 'CHANGELOG' if src == 'CHANGELOG.md' else pathlib.PurePosixPath(src).stem


def build(out_dir):
    out_dir = pathlib.Path(out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    rendered = {}
    for src, page in collect():
        body, title, toc = render((ROOT / src).read_text(encoding='utf-8'), src)
        if src == 'CHANGELOG.md':
            title = 'Changelog'
        rendered[key(src)] = (src, page, body, title or key(src).replace('-', ' ').title(), toc)
    titles = {k: (v[1], v[3]) for k, v in rendered.items()}
    for k, (src, page, body, title, toc) in rendered.items():
        head_title = SITE_NAME + ' documentation' if k == 'README' else f'{title} · {SITE_NAME}'
        doc = TEMPLATE.format(
            title=html.escape(head_title), site=SITE_NAME, repo=REPO_URL, nav=nav(titles, k), body=body,
            toc=toc_html(toc), edit=html.escape(BLOB_URL + src), css=CSS, js=JS,
            wide=' wide' if k == 'README' else '')
        (out_dir / page).write_text(doc, encoding='utf-8')
    assets = ROOT / 'docs' / 'assets'
    if assets.is_dir():
        shutil.copytree(assets, out_dir / 'assets')
    (out_dir / '.nojekyll').write_text('')
    (out_dir / '404.html').write_text(TEMPLATE.format(
        title='Page not found · ' + SITE_NAME, site=SITE_NAME, repo=REPO_URL, nav=nav(titles, None),
        body='<h1>Page not found</h1><p>That page is not part of the documentation. '
             'Start from the <a href="index.html">overview</a>.</p>',
        toc='', edit=html.escape(REPO_URL), css=CSS, js=JS, wide=''), encoding='utf-8')
    return sorted(p.name for p in out_dir.glob('*.html'))


CSS = """
:root{--bg:#07131d;--panel:#0b1c2a;--line:#17324a;--text:#d7e6f0;--muted:#8aa4b8;--accent:#22b8d6;--accent2:#67d9e7;
--code:#0e2436;--radius:10px;color-scheme:dark}
@media (prefers-color-scheme:light){:root{--bg:#f7fafc;--panel:#fff;--line:#dbe6ee;--text:#14222e;--muted:#56707f;
--accent:#0f88a3;--accent2:#0b6f86;--code:#eef4f8;color-scheme:light}}
*{box-sizing:border-box}
html{scroll-padding-top:72px}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:16px;height:56px;padding:0 20px;
background:color-mix(in srgb,var(--panel) 92%,transparent);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.brand{font-weight:700;font-size:17px;color:var(--text);letter-spacing:.2px}.brand span{color:var(--accent)}
header .spacer{flex:1}header .gh{color:var(--muted);font-size:14px}
#menu{display:none;background:none;border:1px solid var(--line);color:var(--text);border-radius:8px;padding:4px 10px;font-size:15px}
.layout{display:grid;grid-template-columns:270px minmax(0,1fr) 220px;max-width:1480px;margin:0 auto}
nav{position:sticky;top:56px;height:calc(100vh - 56px);overflow:auto;padding:18px 14px 40px;border-right:1px solid var(--line)}
nav input{width:100%;padding:8px 10px;margin-bottom:12px;border-radius:8px;border:1px solid var(--line);background:var(--panel);color:var(--text);font:inherit;font-size:14px}
nav a{display:block;padding:5px 10px;border-radius:7px;color:var(--muted);font-size:14.5px;line-height:1.4}
nav a:hover{background:var(--panel);color:var(--text);text-decoration:none}
nav a.active{background:color-mix(in srgb,var(--accent) 16%,transparent);color:var(--text);font-weight:600}
.nav-home{margin-bottom:6px}
.nav-title{margin:16px 10px 4px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--accent2)}
main{min-width:0;padding:28px 44px 80px;max-width:900px}
main.wide{max-width:1040px}
.toc{position:sticky;top:56px;height:calc(100vh - 56px);overflow:auto;padding:28px 16px;font-size:13.5px}
.toc a{display:block;color:var(--muted);padding:3px 0;line-height:1.4}.toc a.toc-3{padding-left:12px}
.toc-title{font-weight:700;margin-bottom:6px;font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--accent2)}
h1,h2,h3,h4{line-height:1.25;position:relative}
h1{font-size:2.1em;margin:.2em 0 .6em}
h2{font-size:1.5em;margin:1.8em 0 .6em;padding-bottom:.3em;border-bottom:1px solid var(--line)}
h3{font-size:1.2em;margin:1.5em 0 .5em}
.anchor{margin-left:.4em;opacity:0;color:var(--muted);font-weight:400}h1:hover .anchor,h2:hover .anchor,h3:hover .anchor,h4:hover .anchor{opacity:1}
img{max-width:100%;height:auto;border-radius:var(--radius)}
code{font:0.88em/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--code);padding:.15em .4em;border-radius:5px}
pre{background:var(--code);border:1px solid var(--line);border-radius:var(--radius);padding:14px 16px;overflow:auto;position:relative}
pre code{background:none;padding:0;font-size:13.5px}
pre .copy{position:absolute;top:8px;right:8px;opacity:0;border:1px solid var(--line);background:var(--panel);color:var(--muted);border-radius:6px;font-size:12px;padding:3px 8px;cursor:pointer}
pre:hover .copy{opacity:1}
.table{overflow:auto;margin:1em 0}
table{border-collapse:collapse;width:100%;font-size:15px}
th,td{border:1px solid var(--line);padding:8px 12px;vertical-align:top;text-align:left}
th{background:var(--panel)}tbody tr:nth-child(even){background:color-mix(in srgb,var(--panel) 55%,transparent)}
blockquote{margin:1em 0;padding:10px 16px;border-left:4px solid var(--accent);background:var(--panel);border-radius:0 var(--radius) var(--radius) 0}
blockquote p{margin:.3em 0}
hr{border:0;border-top:1px solid var(--line);margin:2em 0}
.edit{margin-top:48px;padding-top:16px;border-top:1px solid var(--line);font-size:14px;color:var(--muted)}
@media (max-width:1180px){.layout{grid-template-columns:250px minmax(0,1fr)}.toc{display:none}}
@media (max-width:820px){.layout{display:block}#menu{display:block}
nav{display:none;position:fixed;top:56px;left:0;right:0;bottom:0;height:auto;z-index:4;background:var(--bg)}
nav.open{display:block}main{padding:20px 18px 60px}}
"""

JS = """
document.getElementById('menu').onclick=()=>document.querySelector('nav').classList.toggle('open');
const f=document.getElementById('filter');
f.oninput=()=>{const q=f.value.trim().toLowerCase();
document.querySelectorAll('nav .nav-section').forEach(s=>{let any=false;
s.querySelectorAll('a').forEach(a=>{const hit=!q||a.textContent.toLowerCase().includes(q);a.style.display=hit?'':'none';any=any||hit});
s.style.display=any?'':'none'})};
document.querySelectorAll('pre').forEach(p=>{if(!navigator.clipboard)return;const b=document.createElement('button');
b.className='copy';b.type='button';b.textContent='Copy';b.onclick=()=>navigator.clipboard.writeText(p.innerText.replace(/Copy(ied)?$/,'').trimEnd())
.then(()=>{b.textContent='Copied';setTimeout(()=>b.textContent='Copy',1500)});p.appendChild(b)});
"""

TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{site}: self-hosted remote monitoring and management for Windows and Linux, with Proxmox integration.">
<style>{css}</style>
</head>
<body>
<header><button id="menu" type="button" aria-label="Menu">☰</button>
<a class="brand" href="index.html">HX <span>RMM</span> docs</a><div class="spacer"></div>
<a class="gh" href="{repo}" rel="noopener">GitHub</a><a class="gh" href="{repo}/releases/latest" rel="noopener">Download</a></header>
<div class="layout">
<nav><input id="filter" type="search" placeholder="Filter pages" aria-label="Filter pages">
{nav}
</nav>
<main class="content{wide}">
{body}
<div class="edit"><a href="{edit}" rel="noopener">View this page's source on GitHub</a></div>
</main>
{toc}
</div>
<script>{js}</script>
</body>
</html>
"""


def main(argv):
    out = argv[1] if len(argv) > 1 else str(ROOT / '_site')
    pages = build(out)
    print(f'Built {len(pages)} pages in {out}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
